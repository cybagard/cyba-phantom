package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/sensortime"
)

// expireCase describes one 90-day step for the tests. add inserts per rows.
// Each row has the key `at`, and a young value in each other time column. bulk
// inserts n rows with the key `at`. cost is the cost of a deleted row, as the
// measurement gave it.
type expireCase struct {
	name, table, key, plan string
	stmt                   string
	mk                     func(time.Time, int) retentionStep
	cost                   int
	per, extra             int // rows of one add; rows of setup that stay
	setup                  func(tb testing.TB, db *sql.DB)
	add                    func(tb testing.TB, db *sql.DB, at int64)
	bulk                   func(tb testing.TB, db *sql.DB, n int, at int64)
}

var expireBands = []string{"human", "crawler", "agent-likely", "agent-confirmed"}

// expireCaseNamed returns the case with the name.
func expireCaseNamed(name string) expireCase {
	for _, c := range expireCases {
		if c.name == name {
			return c
		}
	}
	panic("no expire case " + name)
}

// addEventAt inserts one event row. A callback and a score_change row get a
// hash and a leaf index, as the schema needs.
func addEventAt(tb testing.TB, db *sql.DB, kind string, at int64) {
	tb.Helper()
	ev := kind != "request"
	mustExec(tb, db, `INSERT INTO event (ts, kind, hash, leaf_index) SELECT ?, ?, CASE WHEN ? THEN zeroblob(32) END,
		CASE WHEN ? THEN (SELECT coalesce(max(leaf_index) + 1, 0) FROM event) END`, at, kind, ev, ev)
}

var expireCases = []expireCase{
	{
		// The mark says that the day step is done with each day. Else the event
		// step keeps the callbacks of the days that the day step has not done.
		name: "event", table: "event", key: "ts", mk: newEventExpireStep, stmt: deleteEventSQL, cost: 1, per: 3,
		setup: func(tb testing.TB, db *sql.DB) { mustExec(tb, db, metaSetSQL, rollupDoneKey, "9999-12-31") },
		plan:  "SEARCH event USING INTEGER PRIMARY KEY (rowid=?)\nLIST SUBQUERY 1\nSEARCH event USING COVERING INDEX event_ts (ts<?)",
		add: func(tb testing.TB, db *sql.DB, at int64) {
			for _, k := range []string{"request", "callback", "score_change"} {
				addEventAt(tb, db, k, at)
			}
		},
		bulk: func(tb testing.TB, db *sql.DB, n int, at int64) { addEvents(tb, db, "request", n, at, 0, nil, nil) },
	},
	{
		// The key is first_cb_at. issued_at is young for each row. A token
		// with no callback has a NULL key and an old issued_at. It stays.
		name: "token", table: "token", key: "first_cb_at", mk: newTokenExpireStep, stmt: deleteTokenSQL, cost: 1, per: 1, extra: 1,
		plan: "SEARCH token USING INTEGER PRIMARY KEY (rowid=?)\nLIST SUBQUERY 1\nSEARCH token USING COVERING INDEX token_first_cb (first_cb_at<?)",
		setup: func(tb testing.TB, db *sql.DB) {
			mustExec(tb, db, "INSERT INTO token (token_id, session_id, trap_id, issued_at) VALUES ('none', 's', 't', 1)")
		},
		add: func(tb testing.TB, db *sql.DB, at int64) {
			mustExec(tb, db, "INSERT INTO token (token_id, session_id, trap_id, issued_at, first_cb_at) VALUES (?, 's', 't', ?, ?)",
				fmt.Sprint("t", at), rollTDel.UnixMilli(), at)
		},
		bulk: func(tb testing.TB, db *sql.DB, n int, at int64) {
			mustExec(tb, db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < ?)
				INSERT INTO token (token_id, session_id, trap_id, issued_at, first_cb_at) SELECT 't' || i, 's', 't', ?, ? FROM c`,
				n-1, rollTDel.UnixMilli(), at)
		},
	},
	{
		// The key is last_seen. first_seen is young for each row. Each band
		// has a row.
		name: "session", table: "session", key: "last_seen", mk: newSessionExpireStep, stmt: deleteSessionSQL, cost: 4, per: len(expireBands),
		plan: "SEARCH session USING INTEGER PRIMARY KEY (rowid=?)\nLIST SUBQUERY 1\nSEARCH session USING COVERING INDEX session_band_last (band=? AND last_seen<?)",
		add: func(tb testing.TB, db *sql.DB, at int64) {
			for _, b := range expireBands {
				mustExec(tb, db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES (?, ?, ?, 'h', ?)",
					fmt.Sprint(b, at), rollTDel.UnixMilli(), at, b)
			}
		},
		bulk: func(tb testing.TB, db *sql.DB, n int, at int64) { addSessions(tb, db, "s", 0, n, at, 0, nil) },
	},
}

// T-U-11: a row of 91 d is gone. A row at the cutoff and a row of 89 d stay.
// The event rows are of three kinds. The session rows are of the four bands.
// Each step uses its own column, as the other time columns are young.
func TestTU11ExpireStepsDeleteByTheirKey(t *testing.T) {
	cut := rollCutoff(90)
	for _, c := range expireCases {
		t.Run(c.name, func(t *testing.T) {
			r, chunks := rollRig(t, c.mk(rollTDel, 90))
			if c.setup != nil {
				c.setup(t, r.db)
			}
			for _, d := range []int64{-rawDay, -1, 0, rawDay} {
				c.add(t, r.db, cut+d)
			}
			runOK(t, r)
			q := fmt.Sprintf("SELECT count(*) FROM %s WHERE %s < %d", c.table, c.key, cut)
			if old, all := count(t, r.db, q), count(t, r.db, "SELECT count(*) FROM "+c.table); old != 0 || all != 2*c.per+c.extra ||
				fmt.Sprint(*chunks) != fmt.Sprint([]int{c.cost * 2 * c.per}) {
				t.Fatalf("%d old rows, %d rows in all, chunks %v; want 0, %d and [%d]", old, all, *chunks, 2*c.per+c.extra, c.cost*2*c.per)
			}
		})
	}
}

// expireChunks returns the chunks that the steps of cost `cost` make for n old
// rows. A chunk takes at most 1 000 / cost rows. A chunk with that many rows
// counts 1 000, and the last chunk counts cost x the rows left.
func expireChunks(n, cost int) (chunks []int) {
	most := chunkRows / cost
	for ; n >= most; n -= most {
		chunks = append(chunks, chunkRows)
	}
	return append(chunks, cost*n)
}

// T-U-11: 2 500 old rows go in chunks of at most 1 000 / cost rows. The young
// rows stay. With cost 1, the chunks are 1 000, 1 000 and 500. With cost 4,
// they are 10 chunks of 250 rows and one empty chunk.
func TestTU11ExpireStepsRunInChunks(t *testing.T) {
	cut := rollCutoff(90)
	for _, c := range expireCases {
		t.Run(c.name, func(t *testing.T) {
			r, chunks := rollRig(t, c.mk(rollTDel, 90))
			c.bulk(t, r.db, 2500, cut-rawDay)
			c.add(t, r.db, cut+rawDay)
			runOK(t, r)
			want := fmt.Sprint(expireChunks(2500, c.cost))
			if n := count(t, r.db, "SELECT count(*) FROM "+c.table); n != c.per || fmt.Sprint(*chunks) != want {
				t.Fatalf("%d rows left, chunks %v; want %d and %s", n, *chunks, c.per, want)
			}
		})
	}
}

// T-U-11: a step with a cost deletes at most limit / cost rows. It returns cost
// x the rows it deleted. When it took the most rows, it returns the limit.
// With a limit below the cost, it runs no statement and returns the limit. The
// transaction here is over, so any statement would fail.
func TestTU11ExpireStepCostsEachRow(t *testing.T) {
	db := migrated(t)
	cut := rollCutoff(90)
	step := newExpireStep(deleteEventSQL, 3, rollTDel, 90)
	addEvents(t, db, "request", 5, cut-rawDay, 0, nil, nil)
	addEvents(t, db, "request", 1, cut+rawDay, 0, nil, nil)
	for _, c := range []struct{ limit, want, left int }{
		{2, 2, 6},   // below the cost: no row
		{10, 10, 3}, // 3 rows, the most: the limit
		{10, 6, 1},  // 2 rows: cost 3 each
		{10, 0, 1},  // no old row
	} {
		if n, left := call(t, db, step, c.limit), count(t, db, "SELECT count(*) FROM event"); n != c.want || left != c.left {
			t.Fatalf("limit %d: returned %d, %d rows left; want %d and %d", c.limit, n, left, c.want, c.left)
		}
	}
	tx, err := db.Begin()
	check(t, err)
	check(t, tx.Rollback())
	if n, err := step(context.Background(), tx, 2); n != 2 || err != nil {
		t.Fatalf("limit 2 on a closed transaction: %d, %v; want 2 and no error", n, err)
	}
}

// T-U-11: the session step costs 4 for each row. A limit of 1 000 deletes 250
// of 400 old rows and returns the limit. The cost comes from the chunk time of
// a session row, as measured at 4 million rows.
func TestTU11SessionStepCostsFourPerRow(t *testing.T) {
	db := migrated(t)
	addSessions(t, db, "s", 0, 400, rollCutoff(90)-rawDay, 0, nil)
	if n, left := call(t, db, newSessionExpireStep(rollTDel, 90), 1000), count(t, db, "SELECT count(*) FROM session"); n != 1000 || left != 150 {
		t.Fatalf("returned %d, %d rows left; want 1000 and 150", n, left)
	}
}

// T-U-11: each new step keeps the limit that the runner gives it. That is 1 000
// minus the rows of the steps before it. With a limit of 7 and 20 old rows, a
// step of cost 1 deletes 7 rows. The session step deletes 1. A step that used
// the full chunk size would delete more.
func TestTU11ExpireStepsKeepTheLeftoverLimit(t *testing.T) {
	cut := rollCutoff(90)
	for _, c := range expireCases {
		t.Run(c.name, func(t *testing.T) {
			db := migrated(t)
			c.bulk(t, db, 20, cut-rawDay)
			if n, left := call(t, db, c.mk(rollTDel, 90), 7), count(t, db, "SELECT count(*) FROM "+c.table); n != 7 || left != 20-7/c.cost {
				t.Fatalf("returned %d, %d rows left; want 7 and %d", n, left, 20-7/c.cost)
			}
		})
	}
	t.Run("ip_counter", func(t *testing.T) {
		db := migrated(t)
		mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 19)
			INSERT INTO ip_counter (day, ip_hmac, requests, dropped) SELECT '2000-01-01', 'h' || i, 1, 0 FROM c`)
		if n, left := call(t, db, newCounterDeleteStep(rollTDel, 30), 7), count(t, db, "SELECT count(*) FROM ip_counter"); n != 7 || left != 13 {
			t.Fatalf("returned %d, %d rows left; want 7 and 13", n, left)
		}
	})
}

// T-U-11: each statement uses its index, and no plan has a SCAN. The plan is
// compared as a whole.
func TestTU11ExpireStatementsUseTheirIndexes(t *testing.T) {
	db := migrated(t)
	for _, c := range expireCases {
		if p := strings.Join(queryPlan(t, db, c.stmt, 1, 1000), "\n"); p != c.plan {
			t.Errorf("plan of %s:\n%s\nwant:\n%s", c.name, p, c.plan)
		}
	}
	const want = "SEARCH ip_counter USING INTEGER PRIMARY KEY (rowid=?)\nLIST SUBQUERY 1\n" +
		"SEARCH ip_counter USING COVERING INDEX sqlite_autoindex_ip_counter_1 (day<?)"
	if p := strings.Join(queryPlan(t, db, deleteCounterSQL, "2026-03-01", 1000), "\n"); p != want {
		t.Errorf("plan of ip_counter:\n%s\nwant:\n%s", p, want)
	}
}

// T-U-11: the days 1 and 90 are in the range of each step. With 1 day, a row of
// 2 d goes and a row of 12 h stays. With 90 days, a row of 91 d goes and a row
// of 89.5 d stays.
func TestTU11ExpireStepsAcceptTheEdgesOfTheRange(t *testing.T) {
	for _, c := range expireCases {
		for _, days := range []int{1, 90} {
			t.Run(fmt.Sprint(c.name, " ", days, " days"), func(t *testing.T) {
				cut := rollCutoff(days)
				r, chunks := rollRig(t, c.mk(rollTDel, days))
				if c.setup != nil {
					c.setup(t, r.db)
				}
				c.add(t, r.db, cut-rawDay)
				c.add(t, r.db, cut+rawDay/2)
				runOK(t, r)
				q := fmt.Sprintf("SELECT count(*) FROM %s WHERE %s < %d", c.table, c.key, cut)
				if old, all := count(t, r.db, q), count(t, r.db, "SELECT count(*) FROM "+c.table); old != 0 || all != c.per+c.extra ||
					fmt.Sprint(*chunks) != fmt.Sprint([]int{c.cost * c.per}) {
					t.Fatalf("%d old rows, %d rows in all, chunks %v; want 0, %d and [%d]", old, all, *chunks, c.per+c.extra, c.cost*c.per)
				}
			})
		}
	}
}

// T-U-11: a days value outside the range of the step gives a step that
// runs no statement. A zero time does the same. The run stops the writer, and
// no row changes. The events days go from 1 to 90. The raw days go from 1 to
// 30.
func TestTU11ExpireStepsRefuseBadParameters(t *testing.T) {
	for _, c := range []struct {
		name, seed, rows string
		mk               func(time.Time, int) retentionStep
		hi               int
	}{
		{"event", "INSERT INTO event (ts, kind) VALUES (1, 'request')", "event", newEventExpireStep, 91},
		{"token", "INSERT INTO token (token_id, session_id, trap_id, issued_at, first_cb_at) VALUES ('t', 's', 't', 1, 1)", "token", newTokenExpireStep, 91},
		{"session", "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES ('s', 1, 1, 'h', 'human')", "session", newSessionExpireStep, 91},
		{"ip_counter", "INSERT INTO ip_counter (day, ip_hmac, requests, dropped) VALUES ('2000-01-01', 'h', 1, 0)", "ip_counter", newCounterDeleteStep, 31},
	} {
		for _, p := range []struct {
			name string
			t    time.Time
			days int
		}{{"0 days", rollTDel, 0}, {"too many days", rollTDel, c.hi}, {"zero time", time.Time{}, 30}} {
			t.Run(c.name+" "+p.name, func(t *testing.T) {
				r, chunks := rollRig(t, c.mk(p.t, p.days))
				mustExec(t, r.db, c.seed)
				stops(t, r)
				if n := count(t, r.db, "SELECT count(*) FROM "+c.rows); n != 1 || rowsChanged(*chunks) != 0 {
					t.Fatalf("%d rows left, %d changed; want 1 and 0", n, rowsChanged(*chunks))
				}
			})
		}
	}
}

// addCounterDays inserts one ip_counter row for each day.
func addCounterDays(tb testing.TB, db *sql.DB, days ...string) {
	tb.Helper()
	for _, d := range days {
		mustExec(tb, db, "INSERT INTO ip_counter (day, ip_hmac, requests, dropped) VALUES (?, 'h', 1, 0)", d)
	}
}

// counterDays returns the days of the ip_counter rows, in order.
func counterDays(tb testing.TB, db *sql.DB) string {
	tb.Helper()
	return rawText(tb, db, "SELECT coalesce(group_concat(day, ' '), '') FROM (SELECT day FROM ip_counter ORDER BY day)")
}

// T-U-11: tDel is 2026-03-31 12:00 UTC, and the days are 30. The cutoff date is
// 2026-03-01. The row of 2026-02-28 is gone. The rows of 2026-03-01 and later
// stay. The cutoff date is a UTC date. The test sets tDel and the local zone
// 13 h east of UTC. In that zone, the cutoff has the date 2026-03-02.
func TestTU11CounterDeleteKeepsTheDateOfTheCutoff(t *testing.T) {
	zone := time.FixedZone("east", 13*3600)
	setHook(t, &time.Local, zone)
	tDel := time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC).In(zone)
	r, chunks := rollRig(t, newCounterDeleteStep(tDel, 30))
	addCounterDays(t, r.db, "2026-02-27", "2026-02-28", "2026-03-01", "2026-03-02", "2026-03-31")
	runOK(t, r)
	if got, want := counterDays(t, r.db), "2026-03-01 2026-03-02 2026-03-31"; got != want || fmt.Sprint(*chunks) != "[2]" {
		t.Fatalf("days left %q, chunks %v; want %q and [2]", got, *chunks, want)
	}
}

// T-U-11: 2 500 old ip_counter rows go in chunks of 1 000, 1 000 and 500.
func TestTU11CounterDeleteRunsInChunks(t *testing.T) {
	r, chunks := rollRig(t, newCounterDeleteStep(rollTDel, 30))
	mustExec(t, r.db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < 2499)
		INSERT INTO ip_counter (day, ip_hmac, requests, dropped) SELECT '2000-01-01', 'h' || i, 1, 0 FROM c`)
	addCounterDays(t, r.db, "2027-01-11")
	runOK(t, r)
	if n := count(t, r.db, "SELECT count(*) FROM ip_counter WHERE day = '2027-01-11'"); n != 1 ||
		count(t, r.db, "SELECT count(*) FROM ip_counter") != 1 || fmt.Sprint(*chunks) != "[1000 1000 500]" {
		t.Fatalf("%d rows of 2027-01-11, chunks %v; want 1 row left and [1000 1000 500]", n, *chunks)
	}
}

// T-U-11: the run of the writer deletes the old ip_counter rows. The step gets
// S. With S the cutoff date is 2027-01-11. The row of 2027-01-10 goes. The
// rows of 2027-01-11 and 2027-01-12 stay. With S 24 h later, the row of
// 2027-01-11 would go too. With S 24 h earlier, the row of 2027-01-10 would
// stay.
func TestTU11RunStepsDeletesOldIPCounterRows(t *testing.T) {
	r := newRig(t, 4000)
	addCounterDays(t, r.db, "2027-01-10", "2027-01-11", "2027-01-12")
	if err := runWith(t, r, runSteps(rollTDel, 7, 30, 90)); err != nil {
		t.Fatal(err)
	}
	if got, want := counterDays(t, r.db), "2027-01-11 2027-01-12"; got != want {
		t.Fatalf("days left %q, want %q", got, want)
	}
}

// runWith runs steps through the writer of r, which Run serves. The writer
// has ended when it returns. The run has a hang bound, not a run limit, so a
// slow machine does not end it early.
func runWith(t *testing.T, r *rig, steps []retentionStep) error {
	t.Helper()
	_, cancel := r.launchCancelable(context.Background())
	ctx, cancelRun := context.WithTimeout(context.Background(), hangBound)
	defer cancelRun()
	err := r.w.runSteps(ctx, steps)
	r.stopRun(cancel)
	return err
}

// evidenceRig seeds one evidence row for each kind and ts, each with a leaf in
// a real log. It returns a rig that restarts on the same database and log.
func evidenceRig(t *testing.T, kinds []string, ts []int64) *rig {
	t.Helper()
	l, r := realLog(t), newRig(t, 100)
	r.seed(l, len(ts))
	for i, k := range kinds {
		mustExec(t, r.db, "UPDATE event SET kind = ?, ts = ? WHERE leaf_index = ?", k, ts[i], i)
	}
	return r.restart(l, "origin")
}

// T-U-11: the run deletes the event, token and session rows of more than 45 d.
// It keeps the rows of 45 d less 1 min. The events days are not 90 and not
// the raw days. Each step gets S. The old rows are 1 min before the cutoff and
// the young rows are 1 min after it. So a step with S 30 min off or more gives
// another result.
func TestTU11RunStepsDeletesTheRowsOlderThanTheEventsDays(t *testing.T) {
	s, cut, near := rollTDel, rollCutoff(45), int64(time.Minute/time.Millisecond)
	r := evidenceRig(t, []string{"callback", "score_change", "alert_sent", "callback"},
		[]int64{cut - near, cut - 1, cut - 40*rawDay, cut + near})
	for _, name := range []string{"token", "session"} {
		c := expireCaseNamed(name)
		c.add(t, r.db, cut-near)
		c.add(t, r.db, cut+near)
	}
	// The event delete runs before the field clear. So the clear writes only
	// the row that stays.
	mustExec(t, r.db, "CREATE TABLE touched (id INTEGER)")
	mustExec(t, r.db, "CREATE TRIGGER note AFTER UPDATE ON event BEGIN INSERT INTO touched VALUES (old.id); END")
	if err := runWith(t, r, runSteps(s, 7, 30, 45)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, q string }{
		{"event", "SELECT count(*) FROM event WHERE ts = " + fmt.Sprint(cut+near)},
		{"token", "SELECT count(*) FROM token WHERE first_cb_at = " + fmt.Sprint(cut+near)},
		{"session", "SELECT count(*) FROM session WHERE last_seen = " + fmt.Sprint(cut+near)},
	} {
		want := map[string]int{"event": 1, "token": 1, "session": 4}[c.name]
		if n, all := count(t, r.db, c.q), count(t, r.db, "SELECT count(*) FROM "+c.name); n != all || n != want {
			t.Errorf("%s: %d young rows, %d rows in all; want %d of each", c.name, n, all, want)
		}
	}
	if n := count(t, r.db, "SELECT count(*) FROM touched"); n != 1 {
		t.Errorf("the clear wrote %d rows, want the 1 young row", n)
	}
}

// T-U-11: the roll-up counts a request row of more than 45 d that no run
// rolled up. The event delete removes it after that. A request row of 30.5 d
// is counted and removed too. A row of 29.5 d stays. The roll-up step gets S.
// The mark step writes S.
func TestTU11RunStepsRollsUpBeforeTheEventDelete(t *testing.T) {
	r := newRig(t, 100)
	half := rawDay / 2
	addEvents(t, r.db, "request", 1, rollCutoff(45)-rawDay, 0, "s", "v")
	addEvents(t, r.db, "request", 1, rollCutoff(30)-half, 0, "s", "v")
	addEvents(t, r.db, "request", 1, rollCutoff(30)+half, 0, "s", "v")
	if err := runWith(t, r, runSteps(rollTDel, 7, 30, 45)); err != nil {
		t.Fatal(err)
	}
	if n, sum := count(t, r.db, "SELECT count(*) FROM event"), count(t, r.db, "SELECT coalesce(sum(requests), 0) FROM aggregate_day"); n != 1 || sum != 2 {
		t.Fatalf("%d event rows left, %d requests counted; want 1 and 2", n, sum)
	}
	if got, want := metaValue(t, r.db, retentionLastKey), fmt.Sprint(rollTDel.UnixMilli()); got != want {
		t.Fatalf("retention_last %s, want %s", got, want)
	}
}

// T-U-11: events = raw, with 30 and with 1 days. The event step keeps the
// callbacks of the UTC day of the raw cutoff until the day step counts them.
// The cutoff is 2027-01-11 12:00. The callbacks of 05:00 on that day stay after
// run 1. At run 2, 24 h later, the day is done. Run 2 counts them in
// aggregate_day and deletes them. Run 1 counts and deletes the callbacks of
// the day before. It also deletes an evidence row older than the start of the
// cutoff day.
func TestTU11RunStepsKeepsTheCallbacksOfTheCutoffDayUntilCounted(t *testing.T) {
	for _, days := range []int{30, 1} {
		t.Run(fmt.Sprint(days, " days"), func(t *testing.T) {
			tDel := rollTDel.Add(-time.Duration(30-days) * oneDay)
			r, _ := rollRig(t, runSteps(tDel, 7, days, days)...)
			mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band, family) VALUES ('s1', 0, ?, 'h', 'human', 'f')",
				tDel.UnixMilli())
			addEvents(t, r.db, "callback", 2, utc("2027-01-11T05:00:00Z"), 1000, "s1", "a")
			addEvents(t, r.db, "callback", 3, utc("2027-01-10T05:00:00Z"), 1000, "s1", "a")
			addEventAt(t, r.db, "score_change", utc("2027-01-09T05:00:00Z"))
			runOK(t, r)
			if got, want := aggregates(t, r.db), "2027-01-10|a|human|f|0|0|3"; got != want || r.events() != 2 {
				t.Fatalf("after run 1: aggregates %q, %d events; want %q and 2", got, r.events(), want)
			}
			next := tDel.Add(oneDay)
			runAgain(t, r, runSteps(next, 7, days, days)...)
			if got, want := aggregates(t, r.db), "2027-01-10|a|human|f|0|0|3 ; 2027-01-11|a|human|f|0|0|2"; got != want || r.events() != 0 {
				t.Fatalf("after run 2: aggregates %q, %d events; want %q and 0", got, r.events(), want)
			}
		})
	}
}

// T-U-11: with raw days of 0 or 31, or a zero tDel, the event time is tDel.
func TestTU11EventTimeIsTDelForBadRawDays(t *testing.T) {
	for _, c := range []struct {
		name string
		tDel time.Time
		raw  int
	}{{"raw 0", rollTDel, 0}, {"raw 31", rollTDel, 31}, {"zero tDel", time.Time{}, 30}} {
		t.Run(c.name, func(t *testing.T) {
			if got := eventTime(c.tDel, c.raw, 45); !got.Equal(c.tDel) {
				t.Fatalf("event time %v, want %v", got, c.tDel)
			}
		})
	}
}

// T-U-11: an events days value of 0 or 91 gives the step for bad parameters.
// The run ends with an error and the writer stops. A token, a session and an
// evidence row of 100 d stay. No step before the three deletes has a row to
// change. So the result does not depend on the chunk size or the time.
func TestTU11RunStepsRefusesBadEventsDays(t *testing.T) {
	for _, days := range []int{0, 91} {
		t.Run(fmt.Sprint(days, " days"), func(t *testing.T) {
			at := rollCutoff(90) - 10*rawDay
			// The evidence row has a leaf in the log. So the writer passes its
			// start check, and the run reaches the step.
			r := evidenceRig(t, []string{"score_change"}, []int64{at})
			expireCaseNamed("token").add(t, r.db, at)
			expireCaseNamed("session").add(t, r.db, at)
			if err := runWith(t, r, runSteps(rollTDel, 7, 30, days)); err == nil || r.w.Healthy() {
				t.Fatalf("run error %v, healthy %v; want an error and a stopped writer", err, r.w.Healthy())
			}
			if tok, ses, ev := count(t, r.db, "SELECT count(*) FROM token"), count(t, r.db, "SELECT count(*) FROM session"),
				count(t, r.db, "SELECT count(*) FROM event"); tok != 1 || ses != 4 || ev != 1 {
				t.Fatalf("%d tokens, %d sessions, %d events left; want 1, 4 and 1", tok, ses, ev)
			}
		})
	}
}

// T-I-07: leaves of evidence rows that the event delete removed count as
// orphan leaves. After a run that deleted the newest evidence rows, a restart
// on the same database is healthy. It logs the count of the leaves above the
// newest row that is left.
func TestTI07RestartAfterTheEventDeleteLogsOrphanLeaves(t *testing.T) {
	cut := rollCutoff(45)
	n := evidenceRig(t, []string{"callback", "callback", "callback"}, []int64{cut + rawDay, cut - rawDay, cut - 2*rawDay})
	if err := runWith(t, n, runSteps(rollTDel, 7, 30, 45)); err != nil {
		t.Fatal(err)
	}
	if left := count(t, n.db, "SELECT count(*) FROM event"); left != 1 {
		t.Fatalf("%d evidence rows left, want 1", left)
	}
	m := n.restart(n.w.rec.Log, "origin")
	out := m.logTo()
	m.finish()
	if !m.w.Healthy() || out.count("orphan leaves") != 1 || out.count("count=2") != 1 {
		t.Fatalf("healthy %v, log:\n%s", m.w.Healthy(), out.b.String())
	}
}

const boundDay = 24 * time.Hour

// boundSeq drives the sensor clock through one clock fault. It uses the fake
// source of the store tests. The boot clock gives the time that the sensor
// counts. lost is the true time that it does not count: a VM pause. base is
// the true time at boot clock 0.
type boundSeq struct {
	t    *testing.T
	f    *fakeSrc
	c    *sensortime.Clock
	base int64 // unix ms
	lost int64 // ms
	// after gets the result of each check, once the key has committed.
	after func(sensortime.Result)
}

// trueMS returns the true time in unix ms.
func (q *boundSeq) trueMS() int64 {
	return q.base + q.f.boot.Load()/int64(time.Millisecond) + q.lost
}

// wallAt sets the wall clock to the unix ms v at the current boot clock. Then
// the wall clock goes on with the boot clock.
func (q *boundSeq) wallAt(v int64) {
	q.f.skew.Store(v - wall0 - q.f.boot.Load()/int64(time.Millisecond))
}

// wallOff sets the wall clock to the true time plus off.
func (q *boundSeq) wallOff(off time.Duration) { q.wallAt(q.trueMS() + off.Milliseconds()) }

// startBound starts a clock with a wall clock at wallMS. The true time at boot
// clock 0 is base.
func startBound(t *testing.T, base, wallMS int64, stored *sensortime.State) *boundSeq {
	t.Helper()
	q := &boundSeq{t: t, f: &fakeSrc{}, base: base}
	q.wallAt(wallMS)
	c, _, err := sensortime.Start(q.f.source(), sensortime.StartInput{Stored: stored, NextEvent: 1, NextSession: 1})
	if err != nil {
		t.Fatal(err)
	}
	q.c = c
	return q
}

// minutes makes n checks, one for each minute of boot clock. The key commits
// at once, as the writer does it.
func (q *boundSeq) minutes(n int) {
	q.t.Helper()
	for range n {
		q.f.boot.Add(int64(time.Minute))
		res, err := q.c.Check()
		if err != nil {
			q.t.Fatal(err)
		}
		if res.Write {
			q.c.Committed()
		}
		if q.after != nil {
			q.after(res)
		}
	}
}

// s returns S.
func (q *boundSeq) s() time.Time {
	q.t.Helper()
	ms, err := q.c.Now()
	if err != nil {
		q.t.Fatal(err)
	}
	return time.UnixMilli(ms)
}

// The measure of the clock fault sequences (T-U-27). The sensor writes one
// row for each hour of true time while it runs. The row has the S of that
// moment as its time. Each run gets S and follows the schedule on S. Let w be
// the true write time of a row and d the days of a step. Let c be the true
// time of the run that handles the row. Then:
//
//	late  = (c - w - d) - E, where E is the downtime and the pause time
//	        in the span from w + d to c
//	early = d - (c - w)
//
// Late is the wait after the deadline. Early is the time before the deadline.
// A row that no run has handled counts for late, with the end as c. It has no
// early value.

// boundSteps are the steps that the sequences measure, with their days. Raw
// fields clear at 30 d and the address clears at 7 d. Evidence goes at 45 d,
// not 90: with 90, no evidence row reaches its deadline in the 70 d tail. With
// events days above the raw days, eventTime gives S.
var boundSteps = []struct {
	name string
	days int
}{{"raw fields", 30}, {"evidence", 45}, {"addresses", 7}}

// boundLeft are the queries for the first time of the rows that still have
// the value of each step.
var boundLeft = []string{
	"SELECT ts FROM event WHERE " + rawFull,
	"SELECT ts FROM event WHERE kind = 'callback'",
	"SELECT first_seen FROM session WHERE ip IS NOT NULL",
}

// boundResult has the largest late and early values for each step, in the
// order of boundSteps.
type boundResult struct{ late, early [3]time.Duration }

// boundRun is one fault sequence with its rows and its schedule.
type boundRun struct {
	t       *testing.T
	r       *rig
	q       *boundSeq
	rows    []boundRow
	fresh   int        // index of the first row that is not yet in the tables
	down    [][2]int64 // true time of the downtime and the pauses, in ms
	lastDay string
	lastRun time.Duration
	// firstEv and firstSes are the first rowids of the host boot.
	firstEv, firstSes int64
}

// boundRow is a row of the measure. It has its true write time and its time.
// For each step it has the true time of the run that handled it. 0 means that
// no run did.
type boundRow struct {
	w, ts int64
	evid  bool // an evidence row, else a refused row
	c     [3]int64
}

func newBoundRun(t *testing.T, q *boundSeq) *boundRun {
	t.Helper()
	r, _ := rollRig(t)
	mustExec(t, r.db, metaSetSQL, rollupDoneKey, "9999-12-31")
	b := &boundRun{t: t, r: r}
	b.boot(q)
	return b
}

// boot takes a clock of a new host boot. The schedule starts from its S.
func (b *boundRun) boot(q *boundSeq) {
	b.q = q
	q.after = b.check
	b.lastDay, b.lastRun = retentionDay(q.s(), time.UTC), 0
	b.firstEv = int64(count(b.t, b.r.db, "SELECT coalesce(max(id), 0) + 1 FROM event"))
	b.firstSes = int64(count(b.t, b.r.db, "SELECT coalesce(max(rowid), 0) + 1 FROM session"))
}

// check is the schedule of a check. It runs for a new retention day of S, or
// after 25 h of boot clock with no run. A grace jump gives the clock_jump row
// for the rows of this host boot, as the writer does it.
func (b *boundRun) check(res sensortime.Result) {
	if j := res.Jump; j != nil && j.Kind == sensortime.KindGrace {
		b.flush()
		mustExec(b.t, b.r.db, "INSERT INTO clock_jump VALUES (?, ?, ?, ?, ?, ?, ?)", j.ID, b.firstEv,
			count(b.t, b.r.db, "SELECT coalesce(max(id), 0) FROM event"), b.firstSes,
			count(b.t, b.r.db, "SELECT coalesce(max(rowid), 0) FROM session"), j.Size, res.State.S)
	}
	boot := time.Duration(b.q.f.boot.Load())
	s := b.q.s()
	if boot%time.Hour == 0 {
		w := b.q.trueMS()
		b.rows = append(b.rows, boundRow{w: w, ts: s.UnixMilli(), evid: w/time.Hour.Milliseconds()%2 == 1})
	}
	if day := retentionDay(s, time.UTC); day > b.lastDay || boot-b.lastRun >= catchUp {
		b.lastDay, b.lastRun = max(b.lastDay, day), boot
		b.flush()
		runAgain(b.t, b.r, runStepsKnown(s, 7, 30, 45, nil, fixedS(s))...)
		b.look()
	}
}

// flush puts the rows that are not in the tables there. A row at an odd UTC
// hour is an evidence row. A row at an even hour is a refused row. Each row has
// raw fields and an address.
func (b *boundRun) flush() {
	for _, w := range b.rows[b.fresh:] {
		kind := "refused"
		if w.evid {
			kind = "callback"
		}
		addFull(b.t, b.r.db, kind, 1, w.ts, 0)
		mustExec(b.t, b.r.db, "INSERT INTO session (id, first_seen, last_seen, ip, ip_hmac, band) VALUES (?, ?, ?, 'a', 'h', 'human')",
			fmt.Sprint("s", w.ts), w.ts, w.ts)
	}
	b.fresh = len(b.rows)
}

// look notes the true time of the run for each row that a step has just
// handled.
func (b *boundRun) look() {
	now := b.q.trueMS()
	for i := range boundSteps {
		left := map[int64]bool{}
		rows, err := b.r.db.Query(boundLeft[i])
		check(b.t, err)
		for rows.Next() {
			var ts int64
			check(b.t, rows.Scan(&ts))
			left[ts] = true
		}
		check(b.t, rows.Err())
		check(b.t, rows.Close())
		for k := range b.rows[:b.fresh] {
			if row := &b.rows[k]; row.c[i] == 0 && !left[row.ts] {
				row.c[i] = now
			}
		}
	}
}

// excused returns the ms of downtime and pause in [from, to).
func (b *boundRun) excused(from, to int64) (e int64) {
	for _, d := range b.down {
		e += max(min(to, d[1])-max(from, d[0]), 0)
	}
	return e
}

// result takes the largest late and early value of each step. A row that a
// step has not handled counts for late with the end of the sequence.
func (b *boundRun) result() (res boundResult) {
	end := b.q.trueMS()
	for _, row := range b.rows[:b.fresh] {
		for i, bs := range boundSteps {
			if i == 1 && !row.evid {
				continue
			}
			d := int64(bs.days) * rawDay
			c := row.c[i]
			if c == 0 {
				c = end
			} else {
				res.early[i] = max(res.early[i], time.Duration(d-(c-row.w))*time.Millisecond)
			}
			res.late[i] = max(res.late[i], time.Duration(c-row.w-d-b.excused(row.w+d, c))*time.Millisecond)
		}
	}
	return res
}

// hold makes the checks of d of boot clock.
func (b *boundRun) hold(d time.Duration) { b.q.minutes(int(d / time.Minute)) }

// pause makes a VM pause of p. The wall clock is right after it, and the boot
// clock does not count it.
func (b *boundRun) pause(p time.Duration) {
	from := b.q.trueMS()
	b.q.lost += p.Milliseconds()
	b.q.wallOff(0)
	b.down = append(b.down, [2]int64{from, from + p.Milliseconds()})
}

// reboot makes a host reboot after a downtime of d. The wall clock of the new
// host boot has no real-time clock: it starts at 1970.
func (b *boundRun) reboot(d time.Duration) {
	b.flush()
	from := b.q.trueMS()
	st, err := b.q.c.Snapshot()
	check(b.t, err)
	st.BootID = "22222222-2222-4222-8222-222222222222"
	b.down = append(b.down, [2]int64{from, from + d.Milliseconds()})
	b.boot(startBound(b.t, from+d.Milliseconds(), 0, &st))
}

// restart starts the sensor clock again on the same host boot. The new clock
// starts from the snapshot of the old one. The writer and the schedule do not
// start again. The boot clock and the wall clock go on. The rows and the
// clock_jump bounds of the host boot stay.
func (b *boundRun) restart() {
	b.flush()
	st, err := b.q.c.Snapshot()
	check(b.t, err)
	q := &boundSeq{t: b.t, f: b.q.f, base: b.q.base, lost: b.q.lost, after: b.check}
	q.c, _, err = sensortime.Start(q.f.source(), sensortime.StartInput{Stored: &st, NextEvent: 1, NextSession: 1})
	check(b.t, err)
	b.q = q
}

// days returns f days.
func days(f float64) time.Duration { return time.Duration(f * float64(boundDay)) }

// cellRange is the range [lo, hi) of a measured value. A cell with hi = 0 has
// no value to check.
type cellRange struct{ lo, hi time.Duration }

// skip is a cell with no value to check.
var skip = cellRange{}

// exactly is the cell of a value in hours and minutes. The value must match.
func exactly(d time.Duration) cellRange { return cellRange{d, d + 1} }

// aboutDays is the cell of a value of f days with one decimal. The measure
// is at least f less 0.05 d (72 min), and less than f plus 0.05 d.
func aboutDays(f float64) cellRange {
	return cellRange{days(f) - 72*time.Minute, days(f) + 72*time.Minute}
}

// holds reports whether v is in the cell. A cell with no value holds for any v.
func (c cellRange) holds(v time.Duration) bool { return c.hi == 0 || (v >= c.lo && v < c.hi) }

// T-U-27: the late and early values of the clock fault sequences. ADR-043
// gives the values. The steps get S, and the runs follow the schedule. The
// cells are in the order raw fields, evidence, addresses. With no fault, a
// row waits for the next nightly run after its deadline. Each cell must hold
// on both sides: a measure that returns 0 fails.
func TestTU27ClockFaultBounds(t *testing.T) {
	nightly := [3]cellRange{
		exactly(23*time.Hour + 15*time.Minute), exactly(22*time.Hour + 15*time.Minute), exactly(23*time.Hour + 15*time.Minute)}
	same := func(d time.Duration) [3]cellRange { return [3]cellRange{exactly(d), exactly(d), exactly(d)} }
	// A sequence starts at boot clock 0 with the wall clock right. It ends 70 d
	// after its last fault.
	fresh := func(t *testing.T) *boundRun { return newBoundRun(t, startBound(t, wall0, wall0, nil)) }
	for _, c := range []struct {
		name        string
		run         func(b *boundRun)
		late, early [3]cellRange
	}{
		{"wall step forward of 40 d that stays", func(b *boundRun) {
			b.hold(420 * time.Minute)
			b.q.wallOff(40 * boundDay)
			b.hold(70 * boundDay)
		}, nightly, same(23*time.Hour + 45*time.Minute)},
		{"wall step forward of 40 d, then a clock restart on the same host boot", func(b *boundRun) {
			b.hold(420 * time.Minute)
			b.q.wallOff(40 * boundDay)
			b.hold(10 * time.Minute)
			b.restart()
			b.hold(70 * boundDay)
		}, nightly, same(23*time.Hour + 45*time.Minute)},
		{"wall step back of 40 d", func(b *boundRun) {
			b.hold(420 * time.Minute)
			b.q.wallOff(-40 * boundDay)
			b.hold(70 * boundDay)
		}, nightly, same(0)},
		{"VM pause of 20 d", func(b *boundRun) {
			b.hold(days(40.4))
			b.pause(20 * boundDay)
			b.hold(70 * boundDay)
		}, [3]cellRange{aboutDays(20), skip, aboutDays(6.7)}, same(9*time.Hour + 45*time.Minute)},
		{"no clock, sync before 6 h", func(b *boundRun) {
			b.hold(45 * boundDay)
			b.reboot(48 * time.Hour)
			// The rows of these 5 h carry the S that lags the true time.
			b.hold(5 * time.Hour)
			b.q.wallOff(0)
			b.hold(70 * boundDay)
		}, nightly, same(0)},
		{"no clock, sync after 6 h", func(b *boundRun) {
			b.hold(45 * boundDay)
			b.reboot(30 * boundDay)
			b.hold(7 * time.Hour)
			b.q.wallOff(0)
			b.hold(70 * boundDay)
		}, [3]cellRange{aboutDays(29.1), aboutDays(29.9), skip}, same(23*time.Hour + 45*time.Minute)},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := fresh(t)
			c.run(b)
			res := b.result()
			for i, bs := range boundSteps {
				if !c.late[i].holds(res.late[i]) {
					t.Errorf("%s: late %v, want [%v, %v)", bs.name, res.late[i], c.late[i].lo, c.late[i].hi)
				}
				if !c.early[i].holds(res.early[i]) {
					t.Errorf("%s: early %v, want [%v, %v)", bs.name, res.early[i], c.early[i].lo, c.early[i].hi)
				}
			}
		})
	}
}
