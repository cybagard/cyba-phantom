package store

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/token"
)

// capDay is the time of 10:00 UTC on a day of January 2027, in unix ms.
func capDay(n int) int64 { return utc(fmt.Sprintf("2027-01-%02dT10:00:00Z", n)) }

// capLabels lists the rows that the cap can remove, as kind@day, in order.
func capLabels(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT l FROM (
		SELECT kind || '@' || strftime('%d', ts/1000, 'unixepoch') AS l FROM event UNION ALL
		SELECT 'session@' || strftime('%d', last_seen/1000, 'unixepoch') FROM session UNION ALL
		SELECT 'counter@' || substr(day, 9, 2) FROM ip_counter UNION ALL
		SELECT 'token@' || strftime('%d', first_cb_at/1000, 'unixepoch') FROM token WHERE first_cb_at IS NOT NULL UNION ALL
		SELECT 'mint@' || strftime('%d', issued_at/1000, 'unixepoch') FROM mint) ORDER BY l`)
	check(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var l string
		check(t, rows.Scan(&l))
		out = append(out, l)
	}
	return out
}

// removed returns the labels of before that are not in after.
func removed(before, after []string) string {
	var gone []string
	for _, l := range before {
		if i := slices.Index(after, l); i >= 0 {
			after = slices.Delete(slices.Clone(after), i, i+1)
		} else {
			gone = append(gone, l)
		}
	}
	return strings.Join(gone, " ")
}

// addMint inserts one mint row. The set is hex text. The unit is the unit of
// the time at. The counter is first.
func addMint(t *testing.T, db *sql.DB, set string, at, first int64) {
	t.Helper()
	mustExec(t, db, "INSERT INTO mint (set_id, unit, first, count, session_id, issued_at) VALUES (unhex(?), ?, ?, 1, 's', ?)",
		set, token.Unit(time.UnixMilli(at)), first, at)
}

// addHashed inserts n evidence rows of a kind with a hash and the leaf indexes
// from leaf0.
func addHashed(t *testing.T, db *sql.DB, kind string, n int, ts int64, leaf0 int) {
	t.Helper()
	mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < ?)
		INSERT INTO event (ts, kind, hash, leaf_index) SELECT ?, ?, zeroblob(32), ? + i FROM c`, n-1, ts, kind, leaf0)
}

// forcedCap makes the cap state of a test that has begun and is over the cap.
// The measure never reaches the target, so the steps evict all they can.
func forcedCap(r *rig, now time.Time) *capRun {
	c := newCapRun(r.w, 1000, "events.db", now)
	c.begun, c.over = true, true
	c.measure = func(context.Context, *sql.Tx) (int64, error) { return 1 << 40, nil }
	// The kept tables are small, so tier 3 runs. A kept test sets its own.
	c.keptBytes = func(context.Context, *sql.Tx) (int64, error) { return 0, nil }
	return c
}

// T-U-11: the cap evicts in tiers, and in each tier the oldest UTC day first.
// Tier 1 has request, refused, beacon and ip_counter rows. On one day, the
// first source goes first. Tier 2 has mint, session and token rows. A session
// of the band agent-confirmed is in it. Tier 3 has evidence rows. Tier 1 can be
// empty, and then a request row can come. That row goes before the rows of tier
// 2. Each call takes one source.
func TestTU11CapEvictsInTiersOldestDayFirst(t *testing.T) {
	r := newRig(t, 100)
	for _, d := range []int{3, 1, 2} {
		addEvents(t, r.db, "request", 1, capDay(d), 0, nil, nil)
	}
	addEvents(t, r.db, "refused", 1, capDay(2), 0, nil, nil)
	addEvents(t, r.db, "beacon", 1, capDay(4), 0, nil, nil)
	mustExec(t, r.db, "INSERT INTO ip_counter (day, ip_hmac, requests, dropped) VALUES ('2027-01-02', 'h', 1, 0)")
	addHashed(t, r.db, "score_change", 1, capDay(5), 0)
	addHashed(t, r.db, "callback", 1, capDay(1), 1)
	mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES ('1', 0, ?, 'h', 'human')", capDay(1))
	mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES ('3', 0, ?, 'h', 'agent-confirmed')", capDay(3))
	mustExec(t, r.db, "INSERT INTO token (token_id, session_id, trap_id, issued_at, first_cb_at) VALUES ('t', 's', 't', 1, ?)", capDay(2))
	addMint(t, r.db, "01", capDay(2), 0)
	c := forcedCap(r, rollTDel)
	want := []string{"request@01", "request@02", "refused@02", "counter@02", "request@03", "beacon@04", "request@06",
		"session@01", "mint@02", "token@02", "session@03", "callback@01", "score_change@05", ""}
	for i, w := range want {
		if i == 6 {
			// A request row, stored between two chunks.
			addEvents(t, r.db, "request", 1, capDay(6), 0, nil, nil)
		}
		before := capLabels(t, r.db)
		if n := callIn(t, r.db, c.evict, chunkRows); (n == 0) != (w == "") {
			t.Fatalf("call %d returned %d, want the limit unless no row is left", i, n)
		}
		if got := removed(before, capLabels(t, r.db)); got != w {
			t.Fatalf("call %d removed %q, want %q", i, got, w)
		}
	}
	if aggregates(t, r.db) == "" {
		t.Fatal("the request rows went with no roll-up")
	}
}

// T-U-11: a flood of request rows evicts no evidence row while a request row is
// left. 400 more rows come in the first chunk, so they are rows between two
// chunks. The measure is the count of event rows. It is at most 5 when only the
// 5 evidence rows are left. The roll-up keeps the count of each request.
func TestTU11CapFloodEvictsNoEvidenceWhileBulkRowsRemain(t *testing.T) {
	r := newRig(t, 100)
	addEvents(t, r.db, "callback", 5, capDay(1), 1000, nil, nil)
	addEvents(t, r.db, "request", 3000, capDay(2), 1000, nil, "v")
	c := forcedCap(r, rollTDel)
	c.target = 5
	c.measure = func(ctx context.Context, tx *sql.Tx) (n int64, err error) {
		return n, tx.QueryRowContext(ctx, "SELECT count(*) FROM event").Scan(&n)
	}
	flood := onCall(c.evict, func(i int, tx *sql.Tx) {
		if i == 1 {
			_, err := tx.Exec(`WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 399)
				INSERT INTO event (ts, kind, vhost) SELECT ? + i, 'request', 'v' FROM c`, capDay(3))
			check(t, err)
		}
	})
	runAgain(t, r, flood)
	if cb, req, sum := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'"),
		count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"),
		count(t, r.db, "SELECT sum(requests) FROM aggregate_day"); cb != 5 || req != 0 || sum != 3400 {
		t.Fatalf("%d callbacks, %d requests left, %d counted; want 5, 0 and 3400", cb, req, sum)
	}
}

// T-U-11: the cap deletes whole mint units. 3 units have 3 rows each. A limit
// of 4 removes one unit. It does not delete a row of the next unit.
func TestTU11CapKeepsMintUnitsWhole(t *testing.T) {
	r := newRig(t, 100)
	for u := range 3 {
		for f := range 3 {
			addMint(t, r.db, "01", capDay(1)+int64(u)*600_000, int64(f))
		}
	}
	callIn(t, r.db, forcedCap(r, rollTDel).evict, 4)
	if rows, odd := count(t, r.db, "SELECT count(*) FROM mint"), count(t, r.db,
		"SELECT count(*) FROM (SELECT unit FROM mint GROUP BY unit HAVING count(*) != 3)"); rows != 6 || odd != 0 {
		t.Fatalf("%d mint rows, %d split units; want 6 and 0", rows, odd)
	}
}

// T-U-11: tier 2 sees each mint row. Tier 3 starts only after the last one.
// There are four cases. The rows are of the unit of the run. Or they are of
// later units: the wall clock stepped back. Or the run time is before the token
// epoch. Or the rows are of two set_ids. A callback stays while a mint row is
// left.
func TestTU11CapSeesEveryMintRow(t *testing.T) {
	epoch := token.Epoch()
	for _, c := range []struct {
		name string
		now  time.Time
		rows []time.Time
	}{
		{"current unit", rollTDel, []time.Time{rollTDel}},
		{"later unit", rollTDel, []time.Time{rollTDel.Add(24 * time.Hour), rollTDel.Add(48 * time.Hour)}},
		{"run before the epoch", epoch.Add(-time.Hour), []time.Time{epoch.Add(-3 * time.Hour), epoch.Add(-time.Hour), epoch.Add(2 * time.Hour)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 100)
			addHashed(t, r.db, "callback", 1, capDay(1), 0)
			for i, at := range c.rows {
				addMint(t, r.db, "01", at.UnixMilli(), int64(i))
			}
			e := forcedCap(r, c.now)
			for range 10 {
				n := callIn(t, r.db, e.evict, chunkRows)
				mints := count(t, r.db, "SELECT count(*) FROM mint")
				if cb := count(t, r.db, "SELECT count(*) FROM event"); cb == 0 && mints > 0 {
					t.Fatalf("the callback went with %d mint rows left", mints)
				} else if n == 0 {
					if mints != 0 || cb != 0 {
						t.Fatalf("%d mint rows and %d events left at the end", mints, cb)
					}
					return
				}
			}
			t.Fatal("the cap did not end")
		})
	}
	t.Run("two sets", func(t *testing.T) {
		r := newRig(t, 100)
		addMint(t, r.db, "01", capDay(3), 0)
		addMint(t, r.db, "02", capDay(1), 0)
		addHashed(t, r.db, "callback", 1, capDay(1), 0)
		e := forcedCap(r, rollTDel)
		for i, w := range []string{"mint@01", "mint@03", "callback@01", ""} {
			before := capLabels(t, r.db)
			callIn(t, r.db, e.evict, chunkRows)
			if got := removed(before, capLabels(t, r.db)); got != w {
				t.Fatalf("call %d removed %q, want %q", i, got, w)
			}
		}
	})
}

// callIn is call with a context that has a deadline. A hang then fails the test
// in seconds.
func callIn(t *testing.T, db *sql.DB, step retentionStep, limit int) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	check(t, err)
	n, err := step(ctx, tx, limit)
	check(t, err)
	check(t, tx.Commit())
	return n
}

// T-U-11: a source that has a row and removes none ends the eviction. No later
// tier runs, and the step does not spin. The stub in tier 1 stops the test with
// a panic at its 2nd call. The callback of tier 3 stays. A request row with the
// ts 9223372036854775000 does the same: the end of its day overflows int64.
func TestTU11CapStopsWhenASourceRemovesNoRow(t *testing.T) {
	r := newRig(t, 100)
	addHashed(t, r.db, "callback", 1, capDay(1), 0)
	calls := 0
	stub := &capSource{
		oldest: func(context.Context, *sql.Tx) (int64, bool, error) { return capDay(1), true, nil },
		evict: func(context.Context, *sql.Tx, int64, int) (int, error) {
			if calls++; calls > 1 {
				panic("the cap asks a source again that removed no row")
			}
			return 0, nil
		},
	}
	c := forcedCap(r, rollTDel)
	reasons := recordUnmet(c)
	c.tiers = [][]*capSource{{stub}, c.tiers[2]}
	if n := callIn(t, r.db, c.evict, chunkRows); n != 0 || calls != 1 || count(t, r.db, "SELECT count(*) FROM event") != 1 {
		t.Fatalf("returned %d after %d calls of the source, want 0 and 1, and the callback stays", n, calls)
	}
	if got := strings.Join(*reasons, ","); got != "stuck" {
		t.Fatalf("counted %q, want one stuck", got)
	}
	r = newRig(t, 100)
	addEvents(t, r.db, "request", 1, 9223372036854775000, 0, nil, nil)
	addHashed(t, r.db, "callback", 1, capDay(1), 0)
	c = forcedCap(r, rollTDel)
	reasons = recordUnmet(c)
	callIn(t, r.db, c.evict, chunkRows)
	if cb := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'"); cb != 1 {
		t.Fatalf("%d callbacks left after a request row that cannot go, want 1", cb)
	}
	if got := strings.Join(*reasons, ","); got != "stuck" {
		t.Fatalf("counted %q after a request row that cannot go, want one stuck", got)
	}
	// No tier has a row: the eviction ends above the target, and it counts too.
	c = forcedCap(newRig(t, 100), rollTDel)
	reasons = recordUnmet(c)
	callIn(t, c.w.db, c.evict, chunkRows)
	callIn(t, c.w.db, c.evict, chunkRows)
	if got := strings.Join(*reasons, ","); got != "stuck" {
		t.Fatalf("counted %q with no row in any tier, want one stuck for the run", got)
	}
	// A run that reaches the target counts nothing.
	r = newRig(t, 100)
	addHashed(t, r.db, "callback", 1, capDay(1), 0)
	c = forcedCap(r, rollTDel)
	reasons = recordUnmet(c)
	c.measure = func(context.Context, *sql.Tx) (int64, error) { return c.target, nil }
	callIn(t, r.db, c.evict, chunkRows)
	if len(*reasons) != 0 {
		t.Fatalf("counted %q for a run at the target, want nothing", *reasons)
	}
}

// recordUnmet makes c keep the reasons that it counts.
func recordUnmet(c *capRun) *[]string {
	var got []string
	c.unmet = func(reason string) { got = append(got, reason) }
	return &got
}

// T-U-11: the tier-3 delete removes at most the limit in one call. 600 callback
// rows and 600 score_change rows are of one day. A limit of 1 000 leaves 200.
func TestTU11CapEvidenceDeleteKeepsTheLimit(t *testing.T) {
	r := newRig(t, 100)
	addHashed(t, r.db, "callback", 600, capDay(1), 0)
	addHashed(t, r.db, "score_change", 600, capDay(1), 1000)
	callIn(t, r.db, forcedCap(r, rollTDel).evict, chunkRows)
	if n := count(t, r.db, "SELECT count(*) FROM event"); n != 200 {
		t.Fatalf("%d evidence rows left, want 200", n)
	}
}

// capFixture seeds 3 000 young request rows with a body. It returns the bytes
// of the database file after a TRUNCATE checkpoint.
func capFixture(t *testing.T, r *rig) int64 {
	t.Helper()
	mustExec(t, r.db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 2999)
		INSERT INTO event (ts, kind, vhost, body_prefix) SELECT ?, 'request', 'v', randomblob(300) FROM c`, rollTDel.UnixMilli()-3600_000)
	return truncated(t, r)
}

// truncated checkpoints the WAL of r. It returns the size of the database file.
func truncated(t *testing.T, r *rig) int64 {
	t.Helper()
	mustExec(t, r.db, "PRAGMA wal_checkpoint(TRUNCATE)")
	return fileSize(filepath.Join(r.state, "events.db"))
}

// capRunOf runs the steps through the writer, with a run record. The steps are
// the cap steps and a mark step, or the steps that first come from the caller.
// The run has a hang bound, not a run limit, so a slow machine does not end it
// early. It returns the record.
func capRunOf(t *testing.T, r *rig, capBytes int64, first ...retentionStep) *retentionRun {
	t.Helper()
	run := &retentionRun{}
	steps := withCap(append(first, markStep(rollTDel)), run, r.w, capBytes, "events.db", rollTDel, nil, nil)
	ctx, cancel := context.WithTimeout(withRun(context.Background(), run), hangBound)
	defer cancel()
	check(t, serveWithRun(r)(ctx, steps))
	return run
}

// T-U-11: a cap at the exact size of the files does not evict: the size must
// be above the cap. A cap one byte below evicts.
func TestTU11CapEvictsOnlyAboveTheCap(t *testing.T) {
	for _, c := range []struct{ below, evicted bool }{{false, false}, {true, true}} {
		r := newRig(t, 100)
		size := capFixture(t, r)
		if c.below {
			size--
		}
		if run := capRunOf(t, r, size); (run.counts.Evicted > 0) != c.evicted {
			t.Fatalf("cap 1 byte below the size %v: evicted %d, want evicted %v", c.below, run.counts.Evicted, c.evicted)
		}
	}
}

// churn rewrites the same rows many times, so the WAL grows and the live pages
// stay the same.
func churn(t *testing.T, r *rig) {
	t.Helper()
	for i := range 300 {
		mustExec(t, r.db, "UPDATE event SET vhost = ? WHERE id = ?", fmt.Sprint("v", i), i+1)
	}
}

// T-U-11: the run empties the WAL before it measures. The WAL of 300 commits
// would make the size more than the cap. After the checkpoint, the size is 5 %
// below the cap, so no row goes.
func TestTU11CapSettlesTheWALBeforeItMeasures(t *testing.T) {
	r := newRig(t, 100)
	size := capFixture(t, r)
	churn(t, r)
	if wal := fileSize(filepath.Join(r.state, "events.db-wal")); wal < size/4 {
		t.Fatalf("the WAL has %d bytes, want a large one", wal)
	}
	run := capRunOf(t, r, size+size/20)
	if left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"); run.counts.Evicted != 0 || left != 3000 {
		t.Fatalf("evicted %d rows, %d left; want 0 and 3000", run.counts.Evicted, left)
	}
}

// T-U-11: as in a real run, a step before the cap step writes the WAL. It does
// this in the chunks of the run. Its last call is in the chunk of the cap
// step. The cap step must still measure after the checkpoint. So no row goes.
func TestTU11CapSettlesAfterTheStepsOfItsChunk(t *testing.T) {
	r := newRig(t, 100)
	size := capFixture(t, r)
	calls := 0
	churnStep := func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		if calls++; calls > 300 {
			return 0, nil
		}
		_, err := tx.ExecContext(ctx, "UPDATE event SET vhost = ? WHERE id = ?", fmt.Sprint("v", calls), calls)
		return limit, err
	}
	run := capRunOf(t, r, size+size/20, churnStep)
	if left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"); run.counts.Evicted != 0 || left != 3000 {
		t.Fatalf("evicted %d rows, %d left; want 0 and 3000", run.counts.Evicted, left)
	}
}

// T-U-11: the size has the WAL bytes. A reader keeps a snapshot, so the
// checkpoint cannot empty the WAL. The file is below the cap and the file with
// the WAL is above it. The run evicts, and a busy checkpoint is not an error.
func TestTU11CapCountsTheWALInTheSize(t *testing.T) {
	r := newRig(t, 100)
	size := capFixture(t, r)
	rdb := mustOpen(t, r.root, "events.db")
	defer rdb.Close()
	conn, err := rdb.Conn(context.Background())
	check(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(context.Background(), "BEGIN")
	check(t, err)
	var n int
	check(t, conn.QueryRowContext(context.Background(), "SELECT count(*) FROM event").Scan(&n))
	churn(t, r)
	if run := capRunOf(t, r, size+size/20); run.counts.Evicted == 0 || r.w.RetentionCheckpointBusy() != 1 {
		t.Fatalf("evicted %d rows, busy %d; want rows evicted and 1 busy checkpoint", run.counts.Evicted, r.w.RetentionCheckpointBusy())
	}
}

// T-U-11: the cap evicts to 90 % of the cap and the shrink step makes the file
// that small. A request row that the cap removes is in aggregate_day and in
// evicted, not in rolled. The freed pages are in vacuumed.
func TestTU11CapEvictsToNinetyPercentAndCounts(t *testing.T) {
	r := newRig(t, 100)
	capBytes := capFixture(t, r) * 6 / 10
	run := capRunOf(t, r, capBytes)
	left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'")
	sum := count(t, r.db, "SELECT sum(requests) FROM aggregate_day")
	got, c := truncated(t, r), run.counts
	if c.Evicted == 0 || c.Evicted != int64(3000-left) || int64(sum) != c.Evicted || c.Rolled != 0 || c.Vacuumed == 0 {
		t.Fatalf("evicted %d, rolled %d, vacuumed %d, %d counted, %d left; want evicted = counted = %d removed", c.Evicted, c.Rolled, c.Vacuumed, sum, left, 3000-left)
	}
	if got > capBytes*9/10 || newCapRun(r.w, 1000, "events.db", rollTDel).target != 900 {
		t.Fatalf("file %d bytes, want at most 90 %% of the cap %d; the target is 900 for a cap of 1000", got, capBytes)
	}
}

// freedFixture makes a rig with free pages: 1 500 of 3 000 rows are deleted.
func freedFixture(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, 100)
	capFixture(t, r)
	mustExec(t, r.db, "DELETE FROM event WHERE id <= 1500")
	return r
}

// dbPages returns the page count, the free page count and the page size.
func dbPages(t *testing.T, db *sql.DB) (count, free, size int64) {
	t.Helper()
	tx, err := db.Begin()
	check(t, err)
	count, free, size, err = pages(context.Background(), tx)
	check(t, err)
	check(t, tx.Rollback())
	return count, free, size
}

// T-U-11: the shrink step stops when the file is at most 90 % of the cap, with
// free pages left. The first statement frees 16 pages, and vacuumed has that
// exact number. The target is 8 pages below the file, so one statement is
// enough. The second call frees nothing.
func TestTU11CapShrinkStopsAtTheTargetWithFreePagesLeft(t *testing.T) {
	r := freedFixture(t)
	count0, free0, size := dbPages(t, r.db)
	c := &capRun{w: r.w, over: true, target: (count0 - 8) * size}
	run, cur := &retentionRun{}, 0
	steps := []retentionStep{c.shrink}
	for range 2 {
		_, err := r.w.chunkRun(steps, &cur, run)
		check(t, err)
	}
	if count1, free1, _ := dbPages(t, r.db); run.counts.Vacuumed != 16 || free1 != free0-16 || count1 != count0-16 || cur != 1 {
		t.Fatalf("vacuumed %d, free %d of %d, pages %d of %d, step %d; want 16, %d, %d and 1", run.counts.Vacuumed, free1, free0, count1, count0, cur, free0-16, count0-16)
	}
}

// T-U-11: the pages of a shrink statement are from 1 to 16. After a fast
// statement, they grow at most twice, also for a time of 0. From 16 they stay
// 16. After a statement over 50 ms, they are half, at least 1. A statement at
// the budget is fast.
func TestTU11CapShrinkSizesItsStatementFromTheTime(t *testing.T) {
	for _, n := range []int{1, 2, 8, 15, 16} {
		for _, took := range []time.Duration{0, -time.Second, time.Microsecond, time.Millisecond, shrinkBudget} {
			if got := nextShrink(n, took); got < 1 || got > min(2*n, 16) {
				t.Errorf("nextShrink(%d, %v) = %d, want 1 to %d", n, took, got, min(2*n, 16))
			}
		}
		for _, took := range []time.Duration{shrinkBudget + time.Nanosecond, 51 * time.Millisecond, 2 * time.Second} {
			if got := nextShrink(n, took); got != max(n/2, 1) {
				t.Errorf("nextShrink(%d, %v) = %d, want %d", n, took, got, max(n/2, 1))
			}
		}
	}
	for _, c := range []struct {
		n    int
		took time.Duration
		want int
	}{{1, 0, 2}, {2, time.Microsecond, 4}, {4, 0, 8}, {8, 0, 16}, {16, 0, 16}, {16, shrinkBudget, 16}, {10, 40 * time.Millisecond, 12}} {
		if got := nextShrink(c.n, c.took); got != c.want {
			t.Errorf("nextShrink(%d, %v) = %d, want %d", c.n, c.took, got, c.want)
		}
	}
}

// T-U-11: the step has a fake clock. There are 11 statements: one fast, five
// slow and five fast. They use 16, 16, 8, 4, 2, 1, 1, 2, 4, 8 and 16 pages. The
// next one has 16. The test gives the time of each statement.
func TestTU11CapShrinkHalvesAfterASlowOneAndGrowsBack(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "plain.db"))
	check(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	mustExec(t, db, "PRAGMA auto_vacuum = INCREMENTAL")
	mustExec(t, db, "CREATE TABLE t (a BLOB)")
	mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 599) INSERT INTO t SELECT zeroblob(3000) FROM c`)
	mustExec(t, db, "DELETE FROM t")
	slow, fast := 80*time.Millisecond, time.Millisecond
	took, at, took1 := []time.Duration{fast, slow, slow, slow, slow, slow, fast, fast, fast, fast, fast}, rollTDel, time.Duration(0)
	// The step reads the clock at the start of a statement and at its end. The
	// first reading gives the time at. The second one adds the time of the
	// statement.
	reads := 0
	w := &Writer{clock: func() time.Time {
		if reads++; reads%2 == 0 {
			at = at.Add(took1)
		}
		return at
	}}
	s := &capRun{w: w, over: true}
	var used []int
	for _, d := range took {
		took1, reads = d, 0
		used = append(used, cmp.Or(s.stmtPages, shrinkFirst))
		callIn(t, db, s.shrink, chunkRows)
	}
	if fmt.Sprint(used) != "[16 16 8 4 2 1 1 2 4 8 16]" || s.stmtPages != 16 {
		t.Fatalf("statements of %v pages, then %d; want [16 16 8 4 2 1 1 2 4 8 16] and 16", used, s.stmtPages)
	}
}

// T-U-11: a database where incremental_vacuum frees no page makes the shrink
// step end. It does not loop.
func TestTU11CapShrinkEndsWhenNoPageIsFreed(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "plain.db"))
	check(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	mustExec(t, db, "CREATE TABLE t (a BLOB)")
	mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 299) INSERT INTO t SELECT zeroblob(3000) FROM c`)
	mustExec(t, db, "DELETE FROM t")
	if _, free, _ := dbPages(t, db); free == 0 {
		t.Fatal("the database has no free page")
	}
	if n := callIn(t, db, (&capRun{w: &Writer{}, over: true}).shrink, chunkRows); n != 0 {
		t.Fatalf("returned %d, want 0", n)
	}
}

// T-U-11: a cap of 0 adds no step and evicts nothing. With a cap, the cap steps
// come before the mark step, which stays last. The mark step writes its mark
// after the last row has gone.
func TestTU11CapStepsRunBeforeTheMarkStep(t *testing.T) {
	steps := []retentionStep{markStep(rollTDel)}
	if got := withCap(steps, nil, nil, 0, "", rollTDel, nil, nil); len(got) != 1 {
		t.Fatalf("a cap of 0 gave %d steps, want 1", len(got))
	}
	for _, capBytes := range []int64{0, 1} {
		r, s, _ := prodRig(t, 0, nil)
		s.limit = hangBound
		check(t, s.SetMaxBytes(capBytes, "events.db"))
		addEvents(t, r.db, "request", 3, rollTDel.UnixMilli()-3600_000, 1, nil, nil)
		atMark := -1
		s.run = func(ctx context.Context, steps []retentionStep) error {
			wrapped := make([]retentionStep, len(steps))
			for i, step := range steps {
				wrapped[i] = func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
					n, err := step(ctx, tx, limit)
					if _, ok, _ := metaGet(ctx, tx, retentionLastKey); ok && atMark < 0 {
						check(t, tx.QueryRowContext(ctx, "SELECT count(*) FROM event WHERE kind = 'request'").Scan(&atMark))
					}
					return n, err
				}
			}
			return serveWithRun(r)(ctx, wrapped)
		}
		s.runOnce(context.Background())
		left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'")
		if want := map[int64]int{0: 3, 1: 0}[capBytes]; atMark != want || left != want {
			t.Fatalf("cap %d: %d rows when the mark came, %d at the end; want %d", capBytes, atMark, left, want)
		}
	}
}

// pauseFake is a fake block read. Its used bytes are other bytes and the size
// of the database file, read at each call. So the use falls when the file
// shrinks.
type pauseFake struct {
	path         string
	other, total int64
}

func (f pauseFake) block() blockUse {
	used := f.other + fileSize(f.path)
	return blockUse{uint64(used), uint64(f.total - used), 1}
}

func (f pauseFake) need() (int64, error) { return f.block().need(pauseTarget) }

// requests counts the request rows. pauseRig seeds 3 000.
const requests = "SELECT count(*) FROM event WHERE kind = 'request'"

// pauseRig seeds 10 days of tier 1 and tier 2 rows. Each day has 300 request
// rows with a body, a session and a mint row. It returns the bytes of the
// database file and a fake read at 92 % use.
func pauseRig(t *testing.T) (*rig, int64, pauseFake) {
	t.Helper()
	r := newRig(t, 100)
	for d := 1; d <= 10; d++ {
		mustExec(t, r.db, `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 299)
			INSERT INTO event (ts, kind, vhost, body_prefix) SELECT ?1 + i, 'request', 'v', randomblob(300) FROM n`, capDay(d))
		mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES (?, 0, ?, 'h', 'human')", fmt.Sprint("s", d), capDay(d))
		addMint(t, r.db, "01", capDay(d), int64(d))
	}
	db := truncated(t, r)
	return r, db, pauseFake{filepath.Join(r.state, "events.db"), db, 2 * db * 100 / 92}
}

// pauseRunOf runs the pause steps through the writer, with a run record. It
// returns the record and the reasons that the run counted.
func pauseRunOf(t *testing.T, r *rig, capBytes int64, rel string, need func() (int64, error), tune func(*capRun)) (*retentionRun, []string) {
	t.Helper()
	run := &retentionRun{}
	var reasons []string
	steps := pauseSteps(run, r.w, capBytes, rel, rollTDel, need, func(s string) { reasons = append(reasons, s) }, tune)
	ctx, cancel := context.WithTimeout(withRun(context.Background(), run), hangBound)
	defer cancel()
	check(t, serveWithRun(r)(ctx, steps))
	return run, reasons
}

// T-U-31: the use is 92 % and the need is N bytes. After the run, the live
// bytes and the file are at DB - N, or one day of rows below it. The use is
// then below 85 %. The cap is above the file, so the configured cap would evict
// nothing. Its floor is below DB - 2N. The newest day stays.
// In the second run, a reader holds a large WAL. The target comes from the
// bytes of the database file, with no WAL. While the reader holds the WAL, the
// target and the live bytes are at most DB - N. The file does not shrink then.
// After the reader ends and a checkpoint runs, the file is at most DB - N.
func TestTU31PauseRunFreesTheNeed(t *testing.T) {
	for _, held := range []bool{false, true} {
		r, db, fake := pauseRig(t)
		var release func()
		if held {
			rdb := mustOpen(t, r.root, "events.db")
			defer rdb.Close()
			conn, err := rdb.Conn(context.Background())
			check(t, err)
			defer conn.Close()
			_, err = conn.ExecContext(context.Background(), "BEGIN")
			check(t, err)
			var n int
			check(t, conn.QueryRowContext(context.Background(), "SELECT count(*) FROM event").Scan(&n))
			churn(t, r)
			release = func() { _, err := conn.ExecContext(context.Background(), "COMMIT"); check(t, err) }
		}
		need, _ := fake.need()
		capBytes, day := db*11/10, db/10
		wal := fileSize(filepath.Join(r.state, "events.db-wal"))
		if use := fake.block().use(); use < 0.919 || use > 0.921 || capBytes/2 >= db-need || held && wal < need*2 {
			t.Fatalf("held %v: use %v, need %d, file %d, WAL %d, cap %d: the fixture is wrong", held, use, need, db, wal, capBytes)
		}
		// The writer is paused, as in a real pause. It drops the run event.
		r.w.disk = func() (float64, error) { return 0.92, nil }
		var c *capRun
		run, reasons := pauseRunOf(t, r, capBytes, "events.db", fake.need, func(x *capRun) { c = x })
		live := livePages(t, r.db)
		if release != nil {
			release()
		}
		file := truncated(t, r)
		if low := db - need - day; live > db-need || file > db-need || live < low || file < low || c.target > db-need || run.counts.Evicted == 0 || len(reasons) != 0 {
			t.Fatalf("held %v: target %d, live %d, file %d, want from %d to %d; evicted %d, reasons %v", held, c.target, live, file, db-need-day, db-need, run.counts.Evicted, reasons)
		}
		if n := retentionRows(t, r); n != 0 || r.w.Stats().Dropped != (Drops{Evidence: 1}) {
			t.Fatalf("held %v: %d retention rows, drops %+v; want 0 and one evidence drop", held, n, r.w.Stats().Dropped)
		}
		newest := fmt.Sprintf("SELECT count(*) FROM event WHERE kind = 'request' AND ts >= %d", capDay(10))
		if use := fake.block().use(); use >= 0.85 || count(t, r.db, newest) != 300 || count(t, r.db, "SELECT count(*) FROM session WHERE id = 's10'") != 1 {
			t.Fatalf("held %v: use after the run %v, newest day left: want below 0.85 and the whole day", held, use)
		}
	}
}

// T-U-31: a pause run calls need one time, at its first eviction call. This
// holds when the run has more than one eviction call. The target uses the need
// of that call, not the need when pauseSteps returns.
func TestTU31PauseRunReadsTheNeedAtTheFirstEvictionCall(t *testing.T) {
	r, db, _ := pauseRig(t)
	calls, value := 0, db/20
	need := func() (int64, error) { calls++; return value, nil }
	var c *capRun
	run := &retentionRun{}
	steps := pauseSteps(run, r.w, db*11/10, "events.db", rollTDel, need, nil, func(x *capRun) { c = x })
	if calls != 0 {
		t.Fatalf("%d calls of need before the run, want 0", calls)
	}
	value = db / 5
	evicts := 0
	count1 := steps[0]
	steps[0] = func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		evicts++
		return count1(ctx, tx, limit)
	}
	ctx, cancel := context.WithTimeout(withRun(context.Background(), run), hangBound)
	defer cancel()
	check(t, serveWithRun(r)(ctx, steps))
	if evicts < 3 || calls != 1 || c.target != db-db/5 {
		t.Fatalf("%d eviction calls, %d calls of need, target %d; want at least 3, 1 and %d", evicts, calls, c.target, db-db/5)
	}
}

// T-U-31: evidence rows stay when the need is more than tiers 1 and 2 can
// free. The kept bytes are never read. The run counts stuck one time.
func TestTU31PauseRunKeepsEvidenceWhenTheTiersAreEmpty(t *testing.T) {
	r := newRig(t, 100)
	for i, kind := range []string{"callback", "score_change"} {
		mustExec(t, r.db, `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 1499)
			INSERT INTO event (ts, kind, hash, leaf_index, body_prefix) SELECT ?1, ?2, zeroblob(32), ?3 + i, randomblob(300) FROM n`, capDay(1), kind, 1_000_000+i*10_000)
	}
	addEvents(t, r.db, "request", 50, capDay(2), 1, nil, "v")
	mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES ('s', 0, ?, 'h', 'human')", capDay(3))
	db := truncated(t, r)
	const kinds = "SELECT group_concat(kind || ':' || n) FROM (SELECT kind, count(*) AS n FROM event WHERE kind IN ('callback', 'score_change') GROUP BY kind ORDER BY kind)"
	before := rawText(t, r.db, kinds)
	tune := func(c *capRun) {
		c.keptBytes = func(context.Context, *sql.Tx) (int64, error) { t.Error("the kept bytes were read"); return 0, nil }
	}
	_, reasons := pauseRunOf(t, r, db, "events.db", func() (int64, error) { return 1 << 40, nil }, tune)
	if got := rawText(t, r.db, kinds); got != before || before != "callback:1500,score_change:1500" {
		t.Fatalf("evidence rows %q after the run, %q before", got, before)
	}
	if left := count(t, r.db, "SELECT (SELECT count(*) FROM session) + (SELECT count(*) FROM event WHERE kind = 'request')"); left != 0 || !slices.Equal(reasons, []string{reasonStuck}) {
		t.Fatalf("%d rows of tiers 1 and 2 left, reasons %v; want 0 and [stuck]", left, reasons)
	}
}

// T-U-31: a need above half of the cap stops at half of the cap. The rows of
// the newest day stay. A file at or below half of the cap loses no row and no
// page.
func TestTU31PauseRunStopsAtHalfTheCap(t *testing.T) {
	r, db, _ := pauseRig(t)
	half := db * 3 / 2 / 2
	need := func() (int64, error) { return db, nil }
	run, reasons := pauseRunOf(t, r, db*3/2, "events.db", need, nil)
	live, file := livePages(t, r.db), truncated(t, r)
	newest := fmt.Sprintf("SELECT count(*) FROM event WHERE kind = 'request' AND ts >= %d", capDay(10))
	if live > half || file > half || file < half*8/10 || count(t, r.db, newest) != 300 || len(reasons) != 0 {
		t.Fatalf("live %d, file %d, want at most %d and not far below; reasons %v", live, file, half, reasons)
	}
	r, db, _ = pauseRig(t)
	run, reasons = pauseRunOf(t, r, db*3, "events.db", func() (int64, error) { return db, nil }, nil)
	if c := run.counts; c.Evicted != 0 || c.Vacuumed != 0 || len(reasons) != 0 || count(t, r.db, requests) != 3000 {
		t.Fatalf("file below half of the cap: counts %+v, reasons %v", c, reasons)
	}
}

// T-U-31: a failed block read or a failed file read counts fault and evicts
// nothing. A need of 0 or less evicts nothing and counts no reason.
func TestTU31PauseRunEvictsNothingOnAFailedReadOrNoNeed(t *testing.T) {
	huge := func() (int64, error) { return 1 << 40, nil }
	for _, c := range []struct {
		name, rel string
		need      func() (int64, error)
		want      []string
	}{
		{"block read fails", "events.db", func() (int64, error) { return 1 << 40, errors.New("statfs") }, []string{reasonFault}},
		{"file read fails", "missing.db", huge, []string{reasonFault}},
		{"need 0", "events.db", func() (int64, error) { return 0, nil }, nil},
		{"need below 0", "events.db", func() (int64, error) { return -5, nil }, nil},
	} {
		r, db, _ := pauseRig(t)
		run, reasons := pauseRunOf(t, r, db*3/2, c.rel, c.need, nil)
		if cn := run.counts; cn.Evicted != 0 || cn.Vacuumed != 0 || !slices.Equal(reasons, c.want) || count(t, r.db, requests) != 3000 {
			t.Errorf("%s: counts %+v, reasons %v; want nothing evicted and %v", c.name, cn, reasons, c.want)
		}
	}
}

// T-U-31: with no cap, a pause run has no step and evicts no row, also when
// the need is large.
func TestTU31PauseRunWithNoCapHasNoStep(t *testing.T) {
	for _, capBytes := range []int64{0, -1} {
		r, _, _ := pauseRig(t)
		huge := func() (int64, error) { return 1 << 40, nil }
		if steps := pauseSteps(nil, r.w, capBytes, "events.db", rollTDel, huge, nil, nil); len(steps) != 0 {
			t.Fatalf("cap %d: %d steps, want none", capBytes, len(steps))
		}
		run, reasons := pauseRunOf(t, r, capBytes, "events.db", huge, nil)
		if cn := run.counts; cn.Evicted != 0 || cn.Vacuumed != 0 || len(reasons) != 0 || count(t, r.db, requests) != 3000 {
			t.Errorf("cap %d: counts %+v, reasons %v; want nothing evicted", capBytes, cn, reasons)
		}
	}
}

// capDataset seeds the 100 days before rollTDel. Each day has a session with
// an address, 100 request rows with a body, and a callback with a body.
func capDataset(t *testing.T, r *rig) {
	t.Helper()
	capDatasetAt(t, r, rollTDel)
}

// capDatasetAt is capDataset with the base time `base`. The newest rows are
// just before it.
func capDatasetAt(t *testing.T, r *rig, base time.Time) {
	t.Helper()
	ms := base.UnixMilli()
	mustExec(t, r.db, `WITH RECURSIVE d(k) AS (SELECT 0 UNION ALL SELECT k+1 FROM d WHERE k < 99)
		INSERT INTO session (id, first_seen, last_seen, ip, ip_hmac, band)
		SELECT 's' || k, ?1 - k*86400000, ?1 - k*86400000, '192.0.2.1', 'h', 'human' FROM d`, ms)
	mustExec(t, r.db, `WITH RECURSIVE d(k) AS (SELECT 0 UNION ALL SELECT k+1 FROM d WHERE k < 99), n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 99)
		INSERT INTO event (ts, kind, session_id, vhost, body_prefix) SELECT ?1 - k*86400000 - i - 1, 'request', 's' || k, 'v', randomblob(300) FROM d, n`, ms)
	mustExec(t, r.db, `WITH RECURSIVE d(k) AS (SELECT 0 UNION ALL SELECT k+1 FROM d WHERE k < 99)
		INSERT INTO event (ts, kind, session_id, detail, body_prefix, hash, leaf_index)
		SELECT ?1 - k*86400000 - 500, 'callback', 's' || k, '{}', randomblob(8), zeroblob(32), k FROM d`, ms)
}

// livePages returns the bytes of the pages in use.
func livePages(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	count, free, size := dbPages(t, db)
	return (count - free) * size
}

// T-U-11: the cap steps come after the 30-day and the 90-day steps. A run with
// no cap leaves some pages in use. A cap 20 % above that needs no eviction
// after those steps, so no young row goes. Before them, the pages in use would
// be far above the line, and the cap would evict.
func TestTU11CapRunsAfterTheOtherSteps(t *testing.T) {
	base, bs, _ := prodRig(t, 0, nil)
	bs.limit = hangBound
	bs.run = serveWithRun(base)
	capDataset(t, base)
	bs.runOnce(context.Background())
	r, s, _ := prodRig(t, 0, nil)
	s.limit = hangBound
	capDataset(t, r)
	check(t, s.SetMaxBytes(livePages(t, base.db)*12/10, "events.db"))
	var run *retentionRun
	s.run = func(ctx context.Context, steps []retentionStep) error {
		run, _ = ctx.Value(runKey{}).(*retentionRun)
		return serveWithRun(r)(ctx, steps)
	}
	s.runOnce(context.Background())
	if left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"); run.counts.Evicted != 0 || left != 3000 {
		t.Fatalf("evicted %d rows, %d request rows left; want 0 and 3000", run.counts.Evicted, left)
	}
}

// T-U-11: the whole run over 100 days of data, with the cap. The address is
// NULL after 7 d. The callback detail is NULL after 30 d. The request rows of
// 30 d and older are in aggregate_day. The cap removes the request rows of the
// oldest days that are left, and no evidence row. The newest days stay. A run
// with no cap removes none of them.
func TestTU11CapRunOverAHundredDays(t *testing.T) {
	r, s, _ := prodRig(t, 0, nil)
	s.limit = hangBound
	s.run = serveWithRun(r)
	capDataset(t, r)
	s.runOnce(context.Background())
	const live = "SELECT count(*) FROM event WHERE kind = 'request'"
	if n := count(t, r.db, live); n != 3000 {
		t.Fatalf("%d request rows after a run with no cap, want 3000", n)
	}
	// The first run left free pages, so the cap is 95 % of the pages in use.
	check(t, s.SetMaxBytes(livePages(t, r.db)*95/100, "events.db"))
	s.runOnce(context.Background())
	days := rawText(t, r.db, fmt.Sprintf(`SELECT group_concat(k || ':' || n) FROM (SELECT (%d - ts) / 86400000 AS k, count(*) AS n
		FROM event WHERE kind = 'request' GROUP BY k ORDER BY k)`, rollTDel.UnixMilli()))
	parts := strings.Split(days, ",")
	for i, kn := range parts {
		var k, n int
		fmt.Sscanf(kn, "%d:%d", &k, &n)
		if k != i || n != 100 && i != len(parts)-1 {
			t.Fatalf("request days %s: want the newest days, whole, and a part of the last", days)
		}
	}
	cbs := fmt.Sprintf("SELECT count(*) FROM event WHERE kind = 'callback' AND ts > %d", rollCutoff(90))
	if left := count(t, r.db, live); left == 0 || left >= 3000 || count(t, r.db, cbs) != 90 {
		t.Fatalf("%d request rows left, request days %s", left, days)
	}
	if n, sum := count(t, r.db, fmt.Sprintf("SELECT count(*) FROM session WHERE ip IS NOT NULL AND first_seen < %d", rollCutoff(7))),
		count(t, r.db, "SELECT sum(requests) FROM aggregate_day"); n != 0 || sum+count(t, r.db, live) != 10000 {
		t.Fatalf("%d addresses older than 7 d, %d requests counted; want 0 and 10000 with the rows left", n, sum)
	}
	if n := count(t, r.db, fmt.Sprintf("SELECT count(*) FROM event WHERE kind = 'callback' AND (detail IS NOT NULL OR body_prefix IS NOT NULL) AND ts < %d", rollCutoff(30))); n != 0 {
		t.Fatalf("%d callbacks of more than 30 d keep a detail or a body", n)
	}
}

// ti13Run makes the run of T-I-13 with a cap of capBytes. The clock is 91 d
// ahead of the data. It returns the rig and the sums of aggregate_day.
func ti13Run(t *testing.T, capBytes int64) (*rig, string) {
	t.Helper()
	r := newRig(t, 100)
	capDataset(t, r)
	s, _ := fakeSchedule(t, r, time.UTC, rollTDel.Add(91*24*time.Hour), nil)
	s.limit = hangBound
	s.run = serveWithRun(r)
	check(t, s.SetMaxBytes(capBytes, "events.db"))
	s.runOnce(context.Background())
	return r, rawText(t, r.db, "SELECT sum(sessions) || '|' || sum(requests) || '|' || sum(callbacks) FROM aggregate_day")
}

// T-I-13 (store level): the clock is 91 d ahead of the data and the cap is
// small. After the run, the file and the WAL on disk have at most the cap in
// bytes. The sessions, requests and callbacks of aggregate_day are the same as
// in a run with no cap.
func TestTI13RunWithAClockOf91DaysEndsUnderTheCap(t *testing.T) {
	const capBytes = 512 << 10
	_, base := ti13Run(t, 0)
	r, got := ti13Run(t, capBytes)
	file, wal := fileSize(filepath.Join(r.state, "events.db")), fileSize(filepath.Join(r.state, "events.db-wal"))
	if file+wal > capBytes || got != base || !strings.HasPrefix(base, "100|10000|") || strings.HasSuffix(base, "|0") {
		t.Fatalf("file %d + WAL %d bytes, cap %d, sums %q, %q with no cap; want the bytes within the cap and the same sums, with 100 sessions, 10000 requests and callbacks", file, wal, capBytes, got, base)
	}
}

// T-U-11: the counts of a run with the cap are exact over 2 chunks and 2 runs.
// Run 1 ends early after its first eviction chunk. Run 2 ends at its end. The
// evicted rows of the 2 events add up to the rows that went. They also add up
// to the roll-up. Only run 2 frees pages.
func TestTU11CapCountsOverTwoChunksAndTwoRuns(t *testing.T) {
	r := newRig(t, 8)
	r.w.clock = func() time.Time { return rollTDel }
	size := capFixture(t, r)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, _ := fakeSchedule(t, r, time.UTC, rollTDel, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(size*6/10, "events.db"))
	s.run = func(ctx context.Context, steps []retentionStep) error {
		evict := len(steps) - 3
		steps[evict] = onCall(steps[evict], func(i int, _ *sql.Tx) {
			if i == 0 {
				cancel() // this chunk commits, and the run then ends
			}
		})
		return serveWithRun(r)(ctx, steps)
	}
	s.runOnce(ctx)
	s.run = serveWithRun(r)
	s.runOnce(context.Background())
	rows, err := r.db.Query(`SELECT json_extract(detail, '$.evicted'), json_extract(detail, '$.vacuumed'),
		json_extract(detail, '$.rolled') FROM event WHERE kind = 'retention' ORDER BY id`)
	check(t, err)
	var ev, va []int64
	for rows.Next() {
		var e, v, rolled int64
		check(t, rows.Scan(&e, &v, &rolled))
		if rolled != 0 {
			t.Errorf("run %d: rolled %d, want 0", len(ev)+1, rolled)
		}
		ev, va = append(ev, e), append(va, v)
	}
	check(t, rows.Err())
	check(t, rows.Close())
	left := int64(count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"))
	if len(ev) != 2 || ev[0] <= 0 || ev[1] <= 0 || ev[0]+ev[1] != 3000-left || va[0] != 0 || va[1] <= 0 ||
		int64(count(t, r.db, "SELECT sum(requests) FROM aggregate_day")) != 3000-left {
		t.Fatalf("evicted %v, vacuumed %v, %d request rows left; want 2 runs that add up to %d", ev, va, left, 3000-left)
	}
}

// T-U-11: the size of the files comes from the name that Open checked, through
// the root. A rename of the state directory after open does not stop a run with
// a cap.
func TestTU11CapDoesNotNeedThePathOfTheStateDirectory(t *testing.T) {
	r := newRig(t, 100)
	capFixture(t, r)
	check(t, os.Rename(r.state, r.state+"-moved"))
	run := capRunOf(t, r, 1)
	if !r.w.Healthy() || run.counts.Evicted == 0 {
		t.Fatalf("healthy %v, evicted %d; want a healthy writer and rows evicted", r.w.Healthy(), run.counts.Evicted)
	}
}

// T-U-11: the start of the unit of the run is the start of its 10-minute unit.
// This holds on a boundary, and before the token epoch with a remainder. The
// unit before and the unit after start 10 minutes earlier and later.
func TestTU11CapMintOrderStartsAtTheUnitOfTheRun(t *testing.T) {
	epoch := token.Epoch()
	const mask = 1<<20 - 1
	for _, c := range []struct {
		name       string
		now, start time.Time
	}{
		{"after the epoch", epoch.Add(time.Hour + 5*time.Second + 123*time.Millisecond), epoch.Add(time.Hour)},
		{"on a boundary", epoch.Add(time.Hour), epoch.Add(time.Hour)},
		{"1 ms before a boundary", epoch.Add(time.Hour - time.Millisecond), epoch.Add(50 * time.Minute)},
		{"before the epoch with a remainder", epoch.Add(-time.Hour - 7*time.Second), epoch.Add(-70 * time.Minute)},
		{"before the epoch on a boundary", epoch.Add(-time.Hour), epoch.Add(-time.Hour)},
	} {
		o, u := newMintOrder(c.now), int64(token.Unit(c.now))
		got := [3]int64{o.at((u - 1) & mask), o.at(u), o.at((u + 1) & mask)}
		if want := [3]int64{c.start.Add(-10 * time.Minute).UnixMilli(), c.start.UnixMilli(), c.start.Add(10 * time.Minute).UnixMilli()}; got != want {
			t.Errorf("%s: starts %v, want %v", c.name, got, want)
		}
	}
}

// T-U-11: the unit ranges are one range when the first unit is 0. With the
// wrap, they are two. The start of a unit is exact. This holds for the first
// rank, for the unit of the run, and for the top rank.
func TestTU11CapMintOrderRangesAndStarts(t *testing.T) {
	const top, half, start = 1<<20 - 1, 1 << 19, int64(1) << 40
	for _, c := range []struct {
		lo   int64
		want string
	}{{0, "[[0 1048575]]"}, {5, "[[5 1048575] [0 4]]"}} {
		o := mintOrder{lo: c.lo, start: start}
		if got := fmt.Sprint(o.ranges()); got != c.want {
			t.Errorf("lo %d: ranges %s, want %s", c.lo, got, c.want)
		}
		got := [3]int64{o.at(c.lo), o.at((c.lo + half - 1) & top), o.at((c.lo - 1) & top)}
		if want := [3]int64{start - (half-1)*mintUnitMs, start, start + half*mintUnitMs}; got != want {
			t.Errorf("lo %d: starts %v, want %v", c.lo, got, want)
		}
	}
}

// evictMint runs the evict of a mint order in one call.
func evictMint(t *testing.T, r *rig, o mintOrder, end int64, limit int) int {
	t.Helper()
	return callIn(t, r.db, func(ctx context.Context, tx *sql.Tx, _ int) (int, error) {
		return o.evict(ctx, tx, end, limit)
	}, chunkRows)
}

// addUnits inserts rows of set 01, n[i] rows in unit u[i].
func addUnits(t *testing.T, db *sql.DB, units, rows []int) {
	t.Helper()
	for i, u := range units {
		for f := range rows[i] {
			mustExec(t, db, "INSERT INTO mint (set_id, unit, first, count, session_id, issued_at) VALUES (x'01', ?, ?, 1, 's', 0)", u, f)
		}
	}
}

// T-U-11: the oldest mint unit is found on both sides of the wrap, and it goes
// first. With the first unit 0, the order has one range. Else it has two. The
// unit with the lower rank is oldest, also when it has the higher number.
func TestTU11CapMintOrderFindsTheOldestUnitAcrossTheWrap(t *testing.T) {
	for _, c := range []struct {
		lo            int64
		oldest, later int
	}{{0, 3, 1<<20 - 2}, {582681, 582684, 582679}} {
		r := newRig(t, 100)
		o := mintOrder{lo: c.lo, start: rollTDel.UnixMilli()}
		addUnits(t, r.db, []int{c.later, c.oldest}, []int{1, 1})
		tx, err := r.db.Begin()
		check(t, err)
		got, ok, err := o.oldest(context.Background(), tx)
		check(t, err)
		check(t, tx.Rollback())
		if want := o.at(int64(c.oldest)); !ok || got != want {
			t.Fatalf("lo %d: oldest %d %v, want %d", c.lo, got, ok, want)
		}
		if n, left := evictMint(t, r, o, o.at(int64(c.oldest))+mintUnitMs, chunkRows), count(t, r.db, "SELECT unit FROM mint"); n != 1 || left != c.later {
			t.Fatalf("lo %d: removed %d rows, unit %d left; want 1 and %d", c.lo, n, left, c.later)
		}
	}
}

// T-U-11: the evict of a mint order. A unit that starts at the end stays. A
// unit that starts 1 ms before goes. A unit with exactly the rows that are left
// goes whole. A unit with one more row stays, and the call returns the rows
// that it deleted. The call stops after the last row that fits.
func TestTU11CapMintEvictKeepsTheBoundaries(t *testing.T) {
	o := mintOrder{lo: 0, start: rollTDel.UnixMilli()}
	at := func(u int) int64 { return o.at(int64(u)) }
	for _, c := range []struct {
		name            string
		units, rows     []int
		end             int64
		limit           int
		wantN, wantLeft int
	}{
		{"unit at the end", []int{1000}, []int{2}, at(1000), 100, 0, 2},
		{"unit 1 ms before the end", []int{1000}, []int{2}, at(1000) + 1, 100, 2, 0},
		{"rows that fit", []int{1000, 1001}, []int{2, 2}, at(1002), 4, 4, 0},
		{"one row too many", []int{1000, 1001}, []int{2, 3}, at(1002), 4, 2, 3},
		{"stop after the last that fits", []int{1000, 1001, 1002}, []int{2, 2, 1}, at(1003), 4, 4, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 100)
			addUnits(t, r.db, c.units, c.rows)
			if n, left := evictMint(t, r, o, c.end, c.limit), count(t, r.db, "SELECT count(*) FROM mint"); n != c.wantN || left != c.wantLeft {
				t.Fatalf("removed %d, %d rows left; want %d and %d", n, left, c.wantN, c.wantLeft)
			}
		})
	}
}

// T-U-11: the shrink step runs no statement when the database has no free page.
// It runs none when the file is at the target. One byte below, it runs.
func TestTU11CapShrinkStopsWithNoFreePageOrAtTheTarget(t *testing.T) {
	r := newRig(t, 100)
	if _, free, _ := dbPages(t, r.db); free != 0 {
		t.Fatalf("%d free pages in a new database, want 0", free)
	}
	s := &capRun{w: r.w, over: true}
	if n := callIn(t, r.db, s.shrink, chunkRows); n != 0 || s.stmtPages != 0 {
		t.Fatalf("no free page: returned %d, %d pages; want 0 and 0", n, s.stmtPages)
	}
	f := freedFixture(t)
	pc, _, size := dbPages(t, f.db)
	for _, c := range []struct {
		target int64
		ran    bool
	}{{pc * size, false}, {pc*size - 1, true}} {
		s := &capRun{w: f.w, over: true, target: c.target}
		callIn(t, f.db, s.shrink, chunkRows)
		if (s.stmtPages != 0) != c.ran {
			t.Errorf("target %d: statement run %v, want %v", c.target, s.stmtPages != 0, c.ran)
		}
	}
}

// T-U-11: no evidence row goes while a row of tier 1 or tier 2 is left. The
// test has a row of each of the 6 evidence kinds. It has a session of each of
// the 4 bands. It has a mint unit with more rows than the limit. It has a row
// of each other table of the two tiers. At the end, each row is gone.
func TestTU11CapKeepsEvidenceUntilEveryOtherRowIsGone(t *testing.T) {
	r := newRig(t, 100)
	for i, k := range []string{"callback", "score_change", "alert_sent", "bundle_load", "bundle_rejected", "retention"} {
		addHashed(t, r.db, k, 1, capDay(1), i)
	}
	// The bands are on 3 days. The seek must read each band.
	for i, b := range []string{"human", "agent-confirmed", "crawler", "agent-likely"} {
		mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES (?, 0, ?, 'h', ?)", b, capDay([]int{2, 2, 3, 4}[i]), b)
	}
	mustExec(t, r.db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 1499)
		INSERT INTO mint (set_id, unit, first, count, session_id, issued_at) SELECT x'01', 1000, i, 1, 's', ? FROM c`, capDay(2))
	for _, k := range []string{"request", "refused", "beacon"} {
		addEvents(t, r.db, k, 1, capDay(2), 0, nil, nil)
	}
	mustExec(t, r.db, "INSERT INTO ip_counter (day, ip_hmac, requests, dropped) VALUES ('2027-01-02', 'h', 1, 0)")
	mustExec(t, r.db, "INSERT INTO token (token_id, session_id, trap_id, issued_at, first_cb_at) VALUES ('t', 's', 't', 1, ?)", capDay(2))
	const evidence = "SELECT count(*) FROM event WHERE kind IN ('callback', 'score_change', 'alert_sent', 'bundle_load', 'bundle_rejected', 'retention')"
	const others = `SELECT (SELECT count(*) FROM event WHERE kind IN ('request', 'refused', 'beacon')) +
		(SELECT count(*) FROM ip_counter) + (SELECT count(*) FROM session) + (SELECT count(*) FROM mint) + (SELECT count(*) FROM token)`
	c := forcedCap(r, rollTDel)
	for range 50 {
		n := callIn(t, r.db, c.evict, chunkRows)
		if ev, rest := count(t, r.db, evidence), count(t, r.db, others); ev < 6 && rest > 0 {
			t.Fatalf("%d of 6 evidence rows left with %d rows of tier 1 and 2", ev, rest)
		}
		if n == 0 {
			break
		}
	}
	if ev, rest := count(t, r.db, evidence), count(t, r.db, others); ev != 0 || rest != 0 {
		t.Fatalf("%d evidence rows and %d other rows left at the end, want 0 and 0", ev, rest)
	}
}

// newRigAt is newRig with the database at the name rel. It makes one directory
// level: the directory part of rel, when rel has one.
func newRigAt(t *testing.T, rel string) *rig {
	t.Helper()
	q, err := event.NewQueue(100, event.NewCounters())
	check(t, err)
	root, state, _ := newState(t)
	if dir := filepath.Dir(rel); dir != "." {
		check(t, os.Mkdir(filepath.Join(state, dir), 0o700))
	}
	db := mustOpen(t, root, rel)
	t.Cleanup(func() { db.Close() })
	check(t, Migrate(db, "origin"))
	app := &testAppender{next: 100}
	r := &rig{t: t, q: q, db: db, app: app, root: root, state: state, lg: &fakeLog{testAppender: app}, tick: make(chan time.Time)}
	r.w = NewWriter(db, q, false, nil, Recovery{State: root, Origin: "origin", Log: r.lg})
	r.w.tick = r.tick
	return r
}

// T-U-11: SetMaxBytes refuses a bad relative name, a name with no file, a
// directory and a link. It also refuses a regular file that is not the open
// database. These are the WAL, the shm file, another file, and a file in a
// subdirectory. It takes the name of the open database. With a cap of 0, it
// takes any name. It then sets cap 0 and an empty name, and adds no step.
func TestTU11CapSetMaxBytesChecksTheName(t *testing.T) {
	r := newRig(t, 100)
	capFixture(t, r)
	check(t, os.Mkdir(filepath.Join(r.state, "dir"), 0o700))
	check(t, os.Mkdir(filepath.Join(r.state, "sub"), 0o700))
	check(t, os.Symlink("events.db", filepath.Join(r.state, "link.db")))
	check(t, os.WriteFile(filepath.Join(r.state, "other.db"), []byte("x"), 0o600))
	check(t, os.WriteFile(filepath.Join(r.state, "sub", "x.db"), []byte("x"), 0o600))
	s, _ := fakeSchedule(t, r, time.UTC, rollTDel, nil)
	for _, rel := range []string{"", ".", "../x", "/abs", "wrong.db", "dir", "link.db", "events.db-wal", "events.db-shm",
		"other.db", "sub/x.db", "./events.db", "a//events.db"} {
		if err := s.SetMaxBytes(5, rel); err == nil || s.maxBytes != 0 {
			t.Errorf("name %q: error %v, cap %d; want an error and cap 0", rel, err, s.maxBytes)
		}
	}
	if err := s.SetMaxBytes(5, "events.db"); err != nil || s.maxBytes != 5 || s.dbRel != "events.db" {
		t.Errorf("the database name: error %v, cap %d; want none and 5", err, s.maxBytes)
	}
	if err := s.SetMaxBytes(0, "../x"); err != nil || s.maxBytes != 0 || s.dbRel != "" {
		t.Errorf("cap 0 with a bad name: error %v, cap %d, name %q; want none, 0 and an empty name", err, s.maxBytes, s.dbRel)
	}
	bare := NewSchedule(NewWriter(r.db, r.q, false, nil, Recovery{}), 7, 30, 90, nil)
	if err := bare.SetMaxBytes(5, "events.db"); err == nil || bare.maxBytes != 0 {
		t.Errorf("a writer with no state directory: error %v, cap %d; want an error and cap 0", err, bare.maxBytes)
	}
	// A failed query is an error too. The name is the right one.
	closed := newRig(t, 100)
	cs, _ := fakeSchedule(t, closed, time.UTC, rollTDel, nil)
	check(t, closed.db.Close())
	if err := cs.SetMaxBytes(5, "events.db"); err == nil || cs.maxBytes != 0 {
		t.Errorf("a closed database: error %v, cap %d; want an error and cap 0", err, cs.maxBytes)
	}
}

// faultRun checks a database name at SetMaxBytes, tampers with the state
// directory, and makes 2 runs. Each run evicts nothing and the writer stays
// healthy. The schedule writes one fixed log line with no path in it.
func faultRun(t *testing.T, r *rig, rel string, tamper func()) {
	t.Helper()
	addEvents(t, r.db, "request", 3, rollTDel.UnixMilli()-3600_000, 1, nil, nil)
	var out bytes.Buffer
	s, _ := fakeSchedule(t, r, time.UTC, rollTDel, slog.New(slog.NewTextHandler(&out, nil)))
	s.limit = hangBound
	check(t, s.SetMaxBytes(1, rel))
	tamper()
	s.run = serveWithRun(r)
	s.runOnce(context.Background())
	s.runOnce(context.Background())
	if n := s.EarlyEnds(); n != 0 {
		t.Fatalf("%d early ends in 2 runs with a fault, want 0", n)
	}
	left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'")
	if log := out.String(); left != 3 || !r.w.Healthy() || strings.Count(log, "database file not measured") != 1 || strings.Contains(log, "events") {
		t.Fatalf("%d request rows left, healthy %v, log %q; want 3, healthy and one fixed line", left, r.w.Healthy(), log)
	}
	if got := s.CapUnmet(); got != (CapUnmet{Fault: 2}) {
		t.Fatalf("counts %+v after 2 runs with a fault, want 2 faults and nothing else", got)
	}
}

// T-U-11: the trigger has a cap fault in five cases. The database file can be
// missing, as after a rename. A directory can be at the name. A directory part
// of the name can be a file (ENOTDIR). A directory can be at the WAL name. The
// WAL name can give an Lstat error that is not a missing file. A missing WAL
// is no fault: the run evicts and writes no log line.
func TestTU11CapNotAppliedWhenTheNameIsNotTheDatabaseFile(t *testing.T) {
	t.Run("directory at the WAL name", func(t *testing.T) {
		r := newRig(t, 100)
		faultRun(t, r, "events.db", func() {
			wal := filepath.Join(r.state, "events.db-wal")
			check(t, os.Rename(wal, filepath.Join(r.state, "gone-wal")))
			check(t, os.Mkdir(wal, 0o700))
		})
	})
	t.Run("WAL name with an Lstat error", func(t *testing.T) {
		// The database name has 252 characters, so the WAL name has 256. The
		// Lstat of the WAL gives an error that is not a missing file.
		r := newRig(t, 100)
		name := strings.Repeat("a", 252)
		check(t, os.WriteFile(filepath.Join(r.state, name), []byte("x"), 0o600))
		if _, err := r.root.Lstat(name + "-wal"); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Skipf("the file system gives %v for a name of 256 characters", err)
		}
		if n, ok := (&capRun{w: r.w, rel: name}).diskBytes(); ok {
			t.Fatalf("diskBytes gave %d bytes and ok, want the cap fault", n)
		}
	})
	t.Run("missing WAL", func(t *testing.T) {
		r := newRig(t, 100)
		size := capFixture(t, r)
		var out bytes.Buffer
		s, _ := fakeSchedule(t, r, time.UTC, rollTDel, slog.New(slog.NewTextHandler(&out, nil)))
		s.limit = hangBound
		check(t, s.SetMaxBytes(size/2, "events.db"))
		check(t, os.Remove(filepath.Join(r.state, "events.db-wal")))
		s.run = serveWithRun(r)
		s.runOnce(context.Background())
		left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'")
		if left >= 3000 || !r.w.Healthy() || out.Len() != 0 {
			t.Fatalf("%d request rows left, healthy %v, log %q; want rows evicted, healthy and no log", left, r.w.Healthy(), out.String())
		}
	})
	t.Run("missing", func(t *testing.T) {
		r := newRig(t, 100)
		faultRun(t, r, "events.db", func() {
			check(t, os.Rename(filepath.Join(r.state, "events.db"), filepath.Join(r.state, "gone.db")))
		})
	})
	t.Run("directory at the name", func(t *testing.T) {
		r := newRig(t, 100)
		faultRun(t, r, "events.db", func() {
			check(t, os.Rename(filepath.Join(r.state, "events.db"), filepath.Join(r.state, "gone.db")))
			check(t, os.Mkdir(filepath.Join(r.state, "events.db"), 0o700))
		})
	})
	t.Run("a file in place of the directory part", func(t *testing.T) {
		r := newRigAt(t, "sub/events.db")
		faultRun(t, r, "sub/events.db", func() {
			check(t, os.Rename(filepath.Join(r.state, "sub"), filepath.Join(r.state, "sub.moved")))
			check(t, os.WriteFile(filepath.Join(r.state, "sub"), []byte("x"), 0o600))
		})
	})
}

// T-U-11: the statements of the cap use an index. No plan scans event, session,
// token, ip_counter or mint.
func TestTU11CapStatementsUseTheirIndexes(t *testing.T) {
	db := migrated(t)
	for _, c := range []struct {
		q    string
		args []any
		use  string
	}{
		{oldestEventSQL, []any{"callback"}, "event_kind_ts (kind=?)"},
		{oldestSessionSQL, []any{"human"}, "session_band_last (band=?)"},
		{oldestCounterSQL, nil, "sqlite_autoindex_ip_counter_1"},
		{oldestTokenSQL, nil, "token_first_cb"},
		{evictEvidenceSQL, []any{"callback", 1, 1000}, "event_kind_ts (kind=? AND ts<?)"},
		{deleteRawSQL, []any{1, 1000}, "event_kind_ts"},
		{deleteCounterSQL, []any{"2027-01-02", 1000}, "sqlite_autoindex_ip_counter_1"},
		{deleteTokenSQL, []any{1, 1000}, "token_first_cb"},
		{mintNextSQL, []any{""}, "PRIMARY KEY"},
		{mintUnitSQL, []any{"", 1, 2}, "PRIMARY KEY"},
		{mintCountSQL, []any{"", 1, 2}, "PRIMARY KEY"},
		{mintDropSQL, []any{"", 1}, "PRIMARY KEY"},
		{mintDeleteSQL, []any{"", 1, 1000}, "PRIMARY KEY"},
		{evictSeenSQL, []any{"2027-01-01", 1000}, "PRIMARY KEY"},
		{rollupLeftSQL, []any{1}, "event_kind_ts"},
		{keptSQL, nil, "dbstat VIRTUAL TABLE INDEX 0x2"},
	} {
		plan := strings.Join(queryPlan(t, db, c.q, c.args...), "\n")
		for _, table := range []string{"event", "session", "token", "ip_counter", "mint", "rollup_seen"} {
			if strings.Contains(plan, "SCAN "+table) {
				t.Errorf("plan of %q has a SCAN of %s:\n%s", c.q, table, plan)
			}
		}
		if !strings.Contains(plan, c.use) {
			t.Errorf("plan of %q:\n%s\nwant %q", c.q, plan, c.use)
		}
	}
}

// keptSchedule makes a schedule with a cap for runs through the writer. The
// buffer out gets the log. The read of the kept bytes gets a limit of one
// minute, so a slow runner does not count slow. A test that tests the limit
// sets tune again.
func keptSchedule(t *testing.T, r *rig, capBytes int64, out *bytes.Buffer) *Schedule {
	t.Helper()
	s, _ := fakeSchedule(t, r, time.UTC, rollTDel, slog.New(slog.NewTextHandler(out, nil)))
	s.limit = hangBound
	s.tune = func(c *capRun) { c.keptLimit = time.Minute }
	check(t, s.SetMaxBytes(capBytes, "events.db"))
	s.run = serveWithRun(r)
	return s
}

// T-U-28, SEC-41: the tables other than event hold over 90 % of a small cap.
// The test fills aggregate_day, checkpoint and rollup_seen, each alone. A run
// deletes no evidence row. It counts one kept, and the writer stays healthy.
// The log has the fixed line for each run. A second run counts 1 more. No run
// counts a stuck.
func TestTU28KeptRowsOverTheLineKeepTheEvidence(t *testing.T) {
	fill := map[string]string{
		"aggregate_day": `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 2999)
			INSERT INTO aggregate_day (day, vhost, band, family, sessions, requests, callbacks)
			SELECT '2026-12-01', hex(randomblob(60)) || i, 'human', '', 1, 1, 0 FROM c`,
		"checkpoint": `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 3000)
			INSERT INTO checkpoint (tree_size, root_hash, signed_note, created_at) SELECT i, zeroblob(32), hex(randomblob(250)), i FROM c`,
		"rollup_seen": `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 3999)
			INSERT INTO rollup_seen (day, vhost, band, family, session_id) SELECT '2027-02-09', 'v', 'human', '', hex(randomblob(40)) || i FROM c`,
	}
	for table, q := range fill {
		t.Run(table, func(t *testing.T) {
			r := newRig(t, 100)
			mustExec(t, r.db, q)
			addHashed(t, r.db, "callback", 20, rollTDel.UnixMilli()-3600_000, 0)
			var out bytes.Buffer
			s := keptSchedule(t, r, truncated(t, r)-1, &out)
			for run := 1; run <= 2; run++ {
				s.runOnce(context.Background())
				left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'")
				if got := s.CapUnmet(); left != 20 || got != (CapUnmet{Kept: uint64(run)}) || !r.w.Healthy() ||
					strings.Count(out.String(), "msg=\"retention cap not met: kept rows over the cap\"\n") != run {
					t.Fatalf("run %d: %d callbacks left, counts %+v, healthy %v, log %q; want 20, %d kept only, healthy and %d lines",
						run, left, got, r.w.Healthy(), out.String(), run, run)
				}
			}
		})
	}
}

// T-U-28: below the line, tier 3 runs as before. The evidence rows go, the run
// reaches the target, and no reason is counted.
func TestTU28BelowTheLineTierThreeRuns(t *testing.T) {
	r := newRig(t, 100)
	mustExec(t, r.db, "INSERT INTO aggregate_day (day, vhost, band, family, sessions, requests, callbacks) VALUES ('2026-12-01', 'v', 'human', '', 1, 1, 0)")
	addHashed(t, r.db, "callback", 20000, rollTDel.UnixMilli()-3600_000, 0)
	var out bytes.Buffer
	s := keptSchedule(t, r, truncated(t, r)*6/10, &out)
	s.runOnce(context.Background())
	left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'")
	if got := s.CapUnmet(); left >= 20000 || got != (CapUnmet{}) || out.Len() != 0 {
		t.Fatalf("%d callbacks left, counts %+v, log %q; want rows evicted, no count and no log", left, got, out.String())
	}
}

// T-U-28: the kept line is at 90 % of the cap or more, not above it. The kept
// bytes of the test are 900 and 901 for a cap of 1 000, and 899. The run reads
// them one time, however many chunks it has.
func TestTU28KeptLineIsAtNinetyPercent(t *testing.T) {
	for _, c := range []struct {
		bytes int64
		kept  bool
	}{{900, true}, {901, true}, {899, false}} {
		r := newRig(t, 100)
		addHashed(t, r.db, "callback", 3, capDay(1), 0)
		cr := forcedCap(r, rollTDel)
		reasons, reads := recordUnmet(cr), 0
		cr.keptBytes = func(context.Context, *sql.Tx) (int64, error) { reads++; return c.bytes, nil }
		for range 5 {
			callIn(t, r.db, cr.evict, 1)
		}
		left := count(t, r.db, "SELECT count(*) FROM event")
		if reads != 1 || (left == 3) != c.kept || (len(*reasons) == 1 && (*reasons)[0] == "kept") != c.kept {
			t.Fatalf("kept bytes %d: %d reads, %d rows left, counted %q; want 1 read, kept %v", c.bytes, reads, left, *reasons, c.kept)
		}
	}
}

// T-U-28: a failing read of the kept bytes is an error of the step. The other
// statements of the cap do the same. It counts nothing.
func TestTU28KeptReadErrorIsReturned(t *testing.T) {
	r := newRig(t, 100)
	addHashed(t, r.db, "callback", 1, capDay(1), 0)
	c := forcedCap(r, rollTDel)
	reasons := recordUnmet(c)
	boom := errors.New("read failed")
	c.keptBytes = func(context.Context, *sql.Tx) (int64, error) { return 0, boom }
	tx, err := r.db.Begin()
	check(t, err)
	defer tx.Rollback()
	if _, err := c.evict(context.Background(), tx, chunkRows); !errors.Is(err, boom) || len(*reasons) != 0 {
		t.Fatalf("error %v, counted %q; want the read error and no count", err, *reasons)
	}
}

// T-U-28: tier 1 evicts the last request row of a UTC day. Then the seen rows
// of that day go, at most one limit in a call. The measure sees the seen rows
// before the delete. The run meets the target on the chunk that evicts the
// row, and the seen rows still go. The seen rows of a day with a request row
// stay. So do those of an older day. The seen rows are not in the evicted
// count.
func TestTU28SeenRowsOfAnEvictedDayGoInChunks(t *testing.T) {
	r := newRig(t, 100)
	addEvents(t, r.db, "request", 1, capDay(1), 0, nil, nil)
	addEvents(t, r.db, "request", 1, capDay(2), 0, nil, nil)
	addSeen(t, r.db, "2027-01-01", 10)
	addSeen(t, r.db, "2027-01-02", 3)
	addSeen(t, r.db, "2026-12-31", 2)
	const limit = 4
	c := forcedCap(r, rollTDel)
	var measured []int
	c.measure = func(ctx context.Context, tx *sql.Tx) (int64, error) {
		var n int
		err := tx.QueryRowContext(ctx, "SELECT count(*) FROM rollup_seen").Scan(&n)
		if measured = append(measured, n); len(measured) > 1 {
			return 0, err
		}
		return 1 << 40, err
	}
	var tal tally
	ctx := context.WithValue(context.Background(), tallyKey{}, &tal)
	left := func(day string) int {
		return count(t, r.db, "SELECT count(*) FROM rollup_seen WHERE day = '"+day+"'")
	}
	tx := func() *sql.Tx { x, err := r.db.BeginTx(ctx, nil); check(t, err); return x }
	step := func() (n, before int) {
		before = left("2027-01-01")
		x := tx()
		n, err := c.evict(ctx, x, limit)
		check(t, err)
		check(t, x.Commit())
		return n, before - left("2027-01-01")
	}
	// The first call evicts the request row of day 1: day 2 still has one.
	if n, gone := step(); n != limit || gone != 0 || c.seenDay != "2027-01-01" {
		t.Fatalf("first call: returned %d, %d seen rows gone, day %q; want the limit, 0 and 2027-01-01", n, gone, c.seenDay)
	}
	for i, want := range []int{4, 4, 2} {
		if n, gone := step(); n != limit || gone != want {
			t.Fatalf("seen call %d: returned %d, %d rows gone; want the limit and %d", i, n, gone, want)
		}
	}
	if n, gone := step(); n != 0 || gone != 0 || left("2027-01-01") != 0 || left("2027-01-02") != 3 || left("2026-12-31") != 2 {
		t.Fatalf("last call: returned %d, %d gone; day 1 %d, day 2 %d, older day %d seen rows; want 0, 0, 0, 3 and 2",
			n, gone, left("2027-01-01"), left("2027-01-02"), left("2026-12-31"))
	}
	if c.seenDay != "" {
		t.Fatalf("the day %q is still pending after its last seen row went", c.seenDay)
	}
	if len(measured) != 2 || measured[0] != 15 || measured[1] != 5 {
		t.Fatalf("the measure saw %v seen rows, want 15 before the delete and 5 after", measured)
	}
	if left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"); left != 1 || tal[memEvicted] != 1 {
		t.Fatalf("%d request rows left, evicted %d; want 1 and 1, with no seen row in the count", left, tal[memEvicted])
	}
}

// T-U-28: a day that keeps a request row after a chunk keeps its seen rows.
func TestTU28SeenRowsStayWhileTheDayHasARequestRow(t *testing.T) {
	r := newRig(t, 100)
	addEvents(t, r.db, "request", 2, capDay(1), 1, nil, nil)
	addSeen(t, r.db, "2027-01-01", 5)
	c := forcedCap(r, rollTDel)
	for i, want := range []int{5, 5, 2, 0} {
		callIn(t, r.db, c.evict, 3)
		if got := count(t, r.db, "SELECT count(*) FROM rollup_seen"); got != want {
			t.Fatalf("after call %d: %d seen rows, want %d", i+1, got, want)
		}
	}
}

// addAggregates inserts n rows into aggregate_day, one vhost for each row.
func addAggregates(t *testing.T, db *sql.DB, n int) {
	t.Helper()
	for off := 0; off < n; off += 50_000 {
		mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT ? UNION ALL SELECT i+1 FROM c WHERE i < ?)
			INSERT INTO aggregate_day (day, vhost, band, family, sessions, requests, callbacks)
			SELECT '2026-12-01', hex(randomblob(32)) || i, 'human', '', 1, 1, 0 FROM c`, off, off+min(50_000, n-off)-1)
	}
}

// T-U-28, SEC-41: the kept bytes are those of each table and index other than
// event. They include the schema table. A large event table is not in them.
// The expected value is the sum of all objects of dbstat, less the sum of the
// event objects.
func TestTU28KeptBytesLeaveOutTheEventTable(t *testing.T) {
	r := newRig(t, 100)
	addHashed(t, r.db, "callback", 50_000, capDay(1), 0)
	addAggregates(t, r.db, 100)
	addSeen(t, r.db, "2027-01-01", 100)
	var kept, all, ev int64
	check(t, r.db.QueryRow(keptSQL).Scan(&kept))
	check(t, r.db.QueryRow("SELECT sum(pgsize) FROM dbstat WHERE aggregate = TRUE").Scan(&all))
	check(t, r.db.QueryRow(`SELECT sum(pgsize) FROM dbstat WHERE aggregate = TRUE AND
		name IN (SELECT name FROM sqlite_schema WHERE tbl_name = 'event')`).Scan(&ev))
	if kept != all-ev || ev < 50*kept {
		t.Fatalf("kept %d bytes, all %d, event %d; want kept = all - event, and a large event table", kept, all, ev)
	}
}

// T-U-28: the production cap state has a read limit of 50 ms.
func TestTU28KeptReadLimitIs50Milliseconds(t *testing.T) {
	c := newCapRun(newRig(t, 100).w, 1000, "events.db", rollTDel)
	if keptReadLimit != 50*time.Millisecond || c.keptLimit != keptReadLimit {
		t.Fatalf("the limit is %v and the cap state has %v, want 50ms", keptReadLimit, c.keptLimit)
	}
}

// T-U-28: a read of the kept bytes that passes its deadline counts slow, not
// kept. The deadline of 1 ns has passed before the query. The database/sql
// package returns the error before the driver runs. So the test does not
// reach the interrupt of the driver. It does not depend on the speed of the
// machine. It tests the count. Tier 3 does not run. The call returns 0 with
// no error. The transaction still works.
func TestTU28SlowKeptReadStopsAtItsDeadline(t *testing.T) {
	r := newRig(t, 100)
	addAggregates(t, r.db, 100)
	addHashed(t, r.db, "callback", 3, capDay(1), 0)
	c := forcedCap(r, rollTDel)
	c.keptBytes, c.keptLimit = nil, time.Nanosecond
	reasons := recordUnmet(c)
	tx, err := r.db.Begin()
	check(t, err)
	defer tx.Rollback()
	if reason, err := c.keptOver(context.Background(), tx); reason != reasonSlow || err != nil {
		t.Fatalf("reason %q, error %v; want slow and no error", reason, err)
	}
	n, err := c.evict(context.Background(), tx, chunkRows)
	if n != 0 || err != nil || len(*reasons) != 1 || (*reasons)[0] != reasonSlow || !c.done {
		t.Fatalf("evict returned %d and %v, counted %q, done %v; want 0, no error, one slow and done", n, err, *reasons, c.done)
	}
	if _, err := tx.Exec("INSERT INTO meta (key, value) VALUES ('probe', '1')"); err != nil {
		t.Fatalf("the transaction does not work after the deadline: %v", err)
	}
	check(t, tx.Commit())
	if cb := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'"); cb != 3 {
		t.Fatalf("%d callbacks left, want 3", cb)
	}
}

// minKeptRead is the least time of the full read that makes the ratio of
// TestTU28KeptReadStopsInsideALargeTable meaningful.
const minKeptRead = 8 * time.Millisecond

// minKeptLimit is the least deadline of the real-interrupt tests, a quarter of
// minKeptRead. A shorter deadline is too close to the time of a skipped read.
const minKeptLimit = minKeptRead / 4

// T-U-28: the deadline stops the read inside one large table. The table is
// rollup_seen, which is one btree, and it is in the line. F is the least time
// of the full read of the real statement. A read with a deadline of F/4 must
// count slow and end in less than 3/4 of F. A statement with the aggregate
// column checks for an interrupt only between two objects, so it fails this
// test. The test is relative, so it does not depend on the speed of the
// machine. The table grows in steps until the full read is long enough. A
// machine that is too fast for the largest table makes it fail, not skip.
func TestTU28KeptReadStopsInsideALargeTable(t *testing.T) {
	r := newRig(t, 100)
	full := fillSeenForRead(t, r.db)
	tx, err := r.db.Begin()
	check(t, err)
	defer tx.Rollback()
	c := forcedCap(r, rollTDel)
	c.keptBytes, c.keptLimit = nil, full/4
	var read time.Duration
	c.keptTook = func(d time.Duration) { read = d }
	begin := time.Now()
	reason, err := c.keptOver(context.Background(), tx)
	if took := time.Since(begin); reason != reasonSlow || err != nil || took >= full*3/4 {
		t.Fatalf("reason %q, error %v after %v; the full read took %v; want slow, no error, and less than 3/4 of the full time", reason, err, took, full)
	}
	if c.keptLimit < minKeptLimit || read < c.keptLimit {
		t.Fatalf("the deadline is %v and the read took %v; want a deadline of at least %v and a read of at least the deadline", c.keptLimit, read, minKeptLimit)
	}
	if _, err := tx.Exec("INSERT INTO meta (key, value) VALUES ('probe', '1')"); err != nil {
		t.Fatalf("the transaction does not work after the interrupt: %v", err)
	}
	check(t, tx.Commit())
	if n := count(t, r.db, "SELECT count(*) FROM meta WHERE key = 'probe'"); n != 1 {
		t.Fatalf("%d probe rows after the commit, want 1", n)
	}
}

// keptFillRows is the rows that one step adds to rollup_seen. keptFillSteps is
// the most steps that fillSeenForRead makes.
const (
	keptFillRows  = 250_000
	keptFillSteps = 6
)

// fillSeenForRead adds rows to rollup_seen, keptFillRows at a time. It stops
// when the least of 3 full reads of the real statement is at least minKeptRead.
// It returns that time. At the last step it fails with a message that names
// the time.
func fillSeenForRead(t *testing.T, db *sql.DB) time.Duration {
	t.Helper()
	var n int64
	full := time.Duration(0)
	for step := range keptFillSteps {
		for off := step * keptFillRows; off < (step+1)*keptFillRows; off += 50_000 {
			mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT ? UNION ALL SELECT i+1 FROM c WHERE i < ?)
				INSERT INTO rollup_seen (day, vhost, band, family, session_id)
				SELECT '2027-02-09', 'v', 'human', '', hex(randomblob(40)) || i FROM c`, off, off+49_999)
		}
		full = time.Hour
		for range 3 {
			begin := time.Now()
			check(t, db.QueryRow(keptSQL).Scan(&n))
			full = min(full, time.Since(begin))
		}
		if full >= minKeptRead {
			return full
		}
	}
	t.Fatalf("the full read took %v, less than %v, with %d rows: the table is too small for this machine", full, minKeptRead, keptFillSteps*keptFillRows)
	return 0
}

// T-U-28: through a run of the schedule, a slow read counts slow and not kept.
// No evidence row goes and the writer stays healthy. The fixed line is in the
// log for each run. The chunk commits, so the mark step of the run writes its
// meta key. A second run works. After both, the writer writes an event. The
// deadline of 1 ns has passed before the query, so the driver does not run. The
// next test has a real interrupt.
func TestTU28SlowKeptReadLeavesThePoolWorking(t *testing.T) {
	r := newRig(t, 100)
	addAggregates(t, r.db, 3000)
	addHashed(t, r.db, "callback", 20, rollTDel.UnixMilli()-3600_000, 0)
	var out bytes.Buffer
	s := keptSchedule(t, r, truncated(t, r)-1, &out)
	s.tune = func(c *capRun) { c.keptLimit = time.Nanosecond }
	checkSlowRuns(t, r, s, &out)
}

// T-U-28: the operator condition with a real interrupt. The table is a large
// rollup_seen, as in TestTU28KeptReadStopsInsideALargeTable. The deadline is a
// quarter of the full read, so the driver interrupts the read. The two runs
// meet every condition of the test above. A hook records the time of each
// real read. Each read takes at least the deadline. A read that is skipped, or
// that has a deadline that passed before it, returns at once and fails this.
func TestTU28SlowKeptReadWithARealInterruptLeavesThePoolWorking(t *testing.T) {
	r := newRig(t, 100)
	addHashed(t, r.db, "callback", 20, rollTDel.UnixMilli()-3600_000, 0)
	full := fillSeenForRead(t, r.db)
	var out bytes.Buffer
	s := keptSchedule(t, r, truncated(t, r)-1, &out)
	var reads []time.Duration
	s.tune = func(c *capRun) {
		c.keptLimit = full / 4
		c.keptTook = func(d time.Duration) { reads = append(reads, d) }
	}
	checkSlowRuns(t, r, s, &out)
	if limit := full / 4; limit < minKeptLimit || len(reads) != 2 || reads[0] < limit || reads[1] < limit {
		t.Fatalf("the deadline is %v (at least %v needed) and the reads took %v; want 2 reads of at least the deadline", limit, minKeptLimit, reads)
	}
}

// checkSlowRuns makes 2 runs of the schedule. Each must count slow and not
// kept, and delete no evidence row. The writer stays healthy, the log has the
// fixed line for each run, and the mark step writes its key. After the runs,
// the writer writes an event.
func checkSlowRuns(t *testing.T, r *rig, s *Schedule, out *bytes.Buffer) {
	t.Helper()
	for run := 1; run <= 2; run++ {
		mustExec(t, r.db, "DELETE FROM meta WHERE key = 'retention_last'")
		s.runOnce(context.Background())
		if n := s.EarlyEnds(); n != 0 {
			t.Fatalf("run %d: %d early ends, want 0", run, n)
		}
		left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'")
		mark := count(t, r.db, "SELECT count(*) FROM meta WHERE key = 'retention_last'")
		if got := s.CapUnmet(); left != 20 || mark != 1 || got != (CapUnmet{Slow: uint64(run)}) || !r.w.Healthy() ||
			strings.Count(out.String(), "msg=\"retention cap not met: kept read too slow\"\n") != run {
			t.Fatalf("run %d: %d callbacks, %d marks, counts %+v, healthy %v, log %q; want 20, 1, %d slow only, healthy and %d lines",
				run, left, mark, got, r.w.Healthy(), out.String(), run, run)
		}
	}
	// The fake log has no leaf for the callbacks. The start check refuses them.
	mustExec(t, r.db, "DELETE FROM event")
	r.add(event.KindRequest, rollTDel.UnixMilli())
	r.q.Close()
	if err := r.run(context.Background()); err != nil {
		t.Fatalf("the writer failed after the runs: %v", err)
	}
	if n := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"); n != 1 || !r.w.Healthy() {
		t.Fatalf("%d request rows after the runs, error %v; want the new event written", n, r.w.Err())
	}
}

// lateFix is the fixture of the late-start tests. The steps make a chunk. One
// step moves the fake clock of the writer by *prior. The other is the cap step.
// The field reads counts the reads of the kept bytes.
type lateFix struct {
	r       *rig
	c       *capRun
	steps   []retentionStep
	reads   *int
	reasons *[]string
	prior   *time.Duration
}

// lateRead makes a cap state at tier 3 with 3 evidence rows. The kept bytes
// are at the target, so a read gives the reason kept.
func lateRead(t *testing.T, prior, keptLimit time.Duration) lateFix {
	t.Helper()
	r := newRig(t, 100)
	addHashed(t, r.db, "callback", 3, capDay(1), 0)
	now := time.Unix(0, 0)
	r.w.clock = func() time.Time { return now }
	c := forcedCap(r, rollTDel)
	c.keptLimit = keptLimit
	f := lateFix{r: r, c: c, reasons: recordUnmet(c), reads: new(int), prior: &prior}
	c.keptBytes = func(context.Context, *sql.Tx) (int64, error) { *f.reads++; return c.target, nil }
	earlier := func(context.Context, *sql.Tx, int) (int, error) { now = now.Add(*f.prior); return 0, nil }
	f.steps = []retentionStep{earlier, c.evict}
	return f
}

// T-U-28: the read of the kept bytes starts only when the chunk has keptLimit
// plus keptStopMargin of its budget left. An earlier step of 60 ms leaves 40
// ms. The cap step then does not read, and the chunk ends. The next chunk
// reads one time and gives the reason. No evidence row goes.
func TestTU28KeptReadWaitsForANewChunkWhenTheBudgetIsShort(t *testing.T) {
	f := lateRead(t, 60*time.Millisecond, keptReadLimit)
	r, steps, reads, reasons := f.r, f.steps, f.reads, f.reasons
	cur := 0
	rows, err := r.w.chunkRun(steps, &cur, nil)
	check(t, err)
	if rows != chunkRows || cur != 1 || *reads != 0 || len(*reasons) != 0 {
		t.Fatalf("first chunk: %d rows, step %d, %d reads, counted %q; want the chunk to end at the cap step with no read", rows, cur, *reads, *reasons)
	}
	rows, err = r.w.chunkRun(steps, &cur, nil)
	check(t, err)
	if rows != 0 || cur != 2 || *reads != 1 || len(*reasons) != 1 || (*reasons)[0] != reasonKept {
		t.Fatalf("second chunk: %d rows, step %d, %d reads, counted %q; want one read and kept", rows, cur, *reads, *reasons)
	}
	if cb := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'"); cb != 3 {
		t.Fatalf("%d callbacks left, want 3", cb)
	}
}

// T-U-28: an earlier step of 10 ms leaves 90 ms. The read is in the same chunk.
func TestTU28KeptReadStaysInTheChunkWhenTheBudgetIsLongEnough(t *testing.T) {
	f := lateRead(t, 10*time.Millisecond, keptReadLimit)
	r, steps, reads, reasons := f.r, f.steps, f.reads, f.reasons
	cur := 0
	rows, err := r.w.chunkRun(steps, &cur, nil)
	check(t, err)
	if rows != 0 || cur != 2 || *reads != 1 || len(*reasons) != 1 || (*reasons)[0] != reasonKept {
		t.Fatalf("chunk: %d rows, step %d, %d reads, counted %q; want one read and kept in this chunk", rows, cur, *reads, *reasons)
	}
}

// T-U-28: the margin pins the boundary. Take an earlier step of 40 ms, the
// limit of 50 ms and the margin of 10 ms. They make 100 ms. This is not above
// the budget, so the read is in the same chunk. With 41 ms, the read waits.
func TestTU28KeptReadBoundaryOfTheStopMargin(t *testing.T) {
	for _, c := range []struct {
		prior time.Duration
		reads int
	}{{40 * time.Millisecond, 1}, {41 * time.Millisecond, 0}} {
		f := lateRead(t, c.prior, keptReadLimit)
		cur := 0
		_, err := f.r.w.chunkRun(f.steps, &cur, nil)
		check(t, err)
		if *f.reads != c.reads {
			t.Fatalf("an earlier step of %v: %d reads in the first chunk, want %d", c.prior, *f.reads, c.reads)
		}
	}
}

// T-U-28: once the read is known, a later chunk with an earlier step does not
// wait. Chunk 1 reads, finds the size below the line, and evicts day 1. Chunk 2
// has an earlier step of 60 ms. It evicts day 2 and reads nothing.
func TestTU28KnownReadIsNotDeferredByALaterChunk(t *testing.T) {
	f := lateRead(t, 0, keptReadLimit)
	addHashed(t, f.r.db, "callback", 3, capDay(2), 3)
	f.c.keptBytes = func(context.Context, *sql.Tx) (int64, error) { *f.reads++; return 0, nil }
	callbacks := func() int { return count(t, f.r.db, "SELECT count(*) FROM event WHERE kind = 'callback'") }
	cur := 0
	_, err := f.r.w.chunkRun(f.steps, &cur, nil)
	check(t, err)
	if *f.reads != 1 || callbacks() != 3 {
		t.Fatalf("chunk 1: %d reads, %d callbacks; want 1 and 3", *f.reads, callbacks())
	}
	*f.prior, cur = 60*time.Millisecond, 0
	_, err = f.r.w.chunkRun(f.steps, &cur, nil)
	check(t, err)
	if *f.reads != 1 || callbacks() != 0 {
		t.Fatalf("chunk 2: %d reads, %d callbacks; want 1 and 0", *f.reads, callbacks())
	}
}

// T-U-28: a limit above the chunk budget waits one time. The next chunk reads,
// so the run ends and does not loop.
func TestTU28KeptReadWaitsOneTimeForALimitAboveTheBudget(t *testing.T) {
	f := lateRead(t, 0, 2*chunkBudget)
	r, steps, reads, reasons := f.r, f.steps, f.reads, f.reasons
	cur := 0
	for chunk, want := range []int{0, 1} {
		rows, err := r.w.chunkRun(steps, &cur, nil)
		check(t, err)
		if (rows == chunkRows) != (want == 0) || *reads != want {
			t.Fatalf("chunk %d: %d rows, %d reads; want %d reads after it", chunk+1, rows, *reads, want)
		}
	}
	if cur != 2 || len(*reasons) != 1 || (*reasons)[0] != reasonKept {
		t.Fatalf("step %d, counted %q; want the run done with one kept", cur, *reasons)
	}
}

// T-U-28: an error of the chunk context is not a slow read. A deadline of the
// chunk and a cancel of the chunk are returned, and nothing is counted. A read
// that ends at its own deadline is slow, and the next call reads nothing.
func TestTU28ReadErrorsOfTheChunkAreNotSlow(t *testing.T) {
	wait := func(ctx context.Context, _ *sql.Tx) (int64, error) { <-ctx.Done(); return 0, ctx.Err() }
	for name, mk := range map[string]func() (context.Context, context.CancelFunc){
		"deadline": func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 20*time.Millisecond)
		},
		"cancel": func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(20*time.Millisecond, cancel)
			return ctx, cancel
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, 100)
			c := forcedCap(r, rollTDel)
			c.keptBytes, c.keptLimit = wait, time.Hour
			reasons := recordUnmet(c)
			ctx, cancel := mk()
			defer cancel()
			tx, err := r.db.Begin()
			check(t, err)
			defer tx.Rollback()
			reason, err := c.keptOver(ctx, tx)
			if err == nil || reason != "" || len(*reasons) != 0 {
				t.Fatalf("reason %q, error %v, counted %q; want the error and no count", reason, err, *reasons)
			}
		})
	}
	r := newRig(t, 100)
	addHashed(t, r.db, "callback", 3, capDay(1), 0)
	c := forcedCap(r, rollTDel)
	c.keptBytes, c.keptLimit = wait, time.Millisecond
	reasons := recordUnmet(c)
	callIn(t, r.db, c.evict, chunkRows)
	callIn(t, r.db, c.evict, chunkRows)
	if left := count(t, r.db, "SELECT count(*) FROM event"); left != 3 || len(*reasons) != 1 || (*reasons)[0] != reasonSlow {
		t.Fatalf("%d rows left, counted %q; want 3 and one slow", left, *reasons)
	}
}

// T-U-28: an error of the roll-up inside the request source is returned, and
// the chunk can roll back. A trigger on aggregate_day stops the insert. The
// source must not report rows that it removed, and it must not set a seen day.
func TestTU28RollUpErrorOfTheRequestSourceIsReturned(t *testing.T) {
	r := newRig(t, 100)
	mustExec(t, r.db, "CREATE TRIGGER stop_agg BEFORE INSERT ON aggregate_day BEGIN SELECT RAISE(ABORT, 'stopped'); END")
	addEvents(t, r.db, "request", 5, capDay(1), 0, nil, nil)
	c := forcedCap(r, rollTDel)
	tx, err := r.db.Begin()
	check(t, err)
	n, err := c.evict(context.Background(), tx, chunkRows)
	check(t, tx.Rollback())
	if err == nil || n != 0 || c.seenDay != "" {
		t.Fatalf("evict returned %d and %v, seen day %q; want 0, an error and no day", n, err, c.seenDay)
	}
	if left := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'request'"); left != 5 {
		t.Fatalf("%d request rows left, want 5", left)
	}
}

// liveOf returns the live bytes of the cap state, from its own measure.
func liveOf(t *testing.T, c *capRun) int64 {
	t.Helper()
	tx, err := c.w.db.Begin()
	check(t, err)
	defer tx.Rollback()
	v, err := c.live(context.Background(), tx)
	check(t, err)
	return v
}

// T-U-28: the live size counts the seen rows before the delete. The test uses
// no measure hook, so the page counts are read. 5 000 seen rows of a young day
// make the live size larger than that of a database with none. It falls after
// the seen delete, and it stays down after the shrink step.
func TestTU28LiveSizeCountsTheSeenRowsUntilTheyGo(t *testing.T) {
	empty := forcedCap(newRig(t, 100), rollTDel)
	empty.measure = nil
	base := liveOf(t, empty)
	r := newRig(t, 100)
	addEvents(t, r.db, "request", 1, capDay(1), 0, nil, nil)
	mustExec(t, r.db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 4999)
		INSERT INTO rollup_seen (day, vhost, band, family, session_id) SELECT '2027-01-01', 'v', 'human', '', hex(randomblob(24)) || i FROM c`)
	c := forcedCap(r, rollTDel)
	c.measure = nil
	_, _, size := dbPages(t, r.db)
	before := liveOf(t, c)
	if before < base+40*size {
		t.Fatalf("live %d bytes with the seen rows, %d without; want at least 40 pages more", before, base)
	}
	for range 100 {
		if callIn(t, r.db, c.evict, chunkRows) == 0 {
			break
		}
	}
	if left := count(t, r.db, "SELECT count(*) FROM rollup_seen"); left != 0 {
		t.Fatalf("%d seen rows left, want 0", left)
	}
	afterDelete := liveOf(t, c)
	for range 1000 {
		if callIn(t, r.db, c.shrink, chunkRows) == 0 {
			break
		}
	}
	if afterShrink := liveOf(t, c); afterDelete > before-40*size || afterShrink > afterDelete || afterShrink > base+8*size {
		t.Fatalf("live %d before, %d after the delete, %d after the shrink, %d for an empty database; want a fall of 40 pages and a return near the empty size",
			before, afterDelete, afterShrink, base)
	}
}
