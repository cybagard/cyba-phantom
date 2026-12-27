package store

import (
	"database/sql"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
)

// pendingDay makes a callback event in a day that the day step has not counted.
// The mark is the day before it. It returns the start of that day, which is the
// start of the day of the cutoff for 90 days.
func pendingDay(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	day := rollupDayStart(rollCutoff(90))
	mustExec(t, db, metaSetSQL, rollupDoneKey, rollupDay(day-1))
	mustExec(t, db, "INSERT INTO event (id, ts, kind, hash, leaf_index) VALUES (10, ?, 'callback', zeroblob(32), 10)", day+hourMs)
	return day
}

// callbackDay returns the aggregate rows of the day 2027-01-11 as text:
// day|band|family|sessions|requests|callbacks, in key order. Other days are
// left out.
func callbackDay(t *testing.T, db *sql.DB) string {
	t.Helper()
	return rawText(t, db, `SELECT coalesce(group_concat(day || '|' || band || '|' || family || '|' || sessions || '|' || requests || '|' || callbacks, ' ; '), '')
		FROM (SELECT * FROM aggregate_day WHERE day = '2027-01-11' ORDER BY vhost, band, family)`)
}

func sessionRowids(t *testing.T, db *sql.DB) string {
	t.Helper()
	return rawText(t, db, "SELECT coalesce(group_concat(rowid, ' '), '') FROM (SELECT rowid FROM session ORDER BY rowid)")
}

// T-U-11: the session delete of the retention run keeps each session row.
// The row has a last_seen at or after the start of the day of the day step.
// The session 1 is before that day and goes. The sessions 2 and 3 are at the
// start of the day and inside it. Both are before the cutoff. They stay.
func TestTU11SessionDeleteKeepsRowsOfThePendingDay(t *testing.T) {
	db := migrated(t)
	day := pendingDay(t, db)
	seedSession(t, db, 1, day-1)
	seedSession(t, db, 2, day)
	seedSession(t, db, 3, day+hourMs)
	call(t, db, newJumpSessionExpireStep(rollTDel, 90), 1000)
	if left := sessionRowids(t, db); left != "2 3" {
		t.Fatalf("session rowids left %q, want 2 3", left)
	}
}

// T-U-11: the same gate on the corrected path. A clock_jump row with the sum
// -48 h puts the three sessions before the corrected cutoff. The gate is in
// stored time, so the sessions at or after the start of the pending day stay.
func TestTU11SessionDeleteGateHoldsWithAClockJump(t *testing.T) {
	db := migrated(t)
	day := pendingDay(t, db)
	seedSession(t, db, 1, day-1)
	seedSession(t, db, 2, day)
	seedSession(t, db, 3, day+hourMs)
	addJumps(t, db, []testJump{{1, 3, -48 * hourMs}})
	call(t, db, newJumpSessionExpireStep(rollTDel, 90), 1000)
	if left := sessionRowids(t, db); left != "2 3" {
		t.Fatalf("session rowids left %q, want 2 3", left)
	}
}

// T-U-11: with no pending day, the gate does not hold a row back. The same
// sessions go on both paths.
func TestTU11SessionDeleteWithNoPendingDayUsesTheCutoff(t *testing.T) {
	for _, jumped := range []bool{false, true} {
		db := migrated(t)
		day := rollupDayStart(rollCutoff(90))
		seedSession(t, db, 1, day)
		seedSession(t, db, 2, rollCutoff(90))
		if jumped {
			addJumps(t, db, []testJump{{1, 2, 0}})
		}
		call(t, db, newJumpSessionExpireStep(rollTDel, 90), 1000)
		if left := sessionRowids(t, db); left != "2" {
			t.Fatalf("jumped %v: session rowids left %q, want 2", jumped, left)
		}
	}
}

// T-U-11: tier 2 of the DB cap evicts a session row with no roll-up gate. A
// callback day is pending, and the session has its last_seen in that day. The
// cap evicts the row, so it can reach its target. The callback row of tier 3
// stays, as one call takes one source.
func TestTU11CapTierTwoEvictsTheSessionOfAPendingDay(t *testing.T) {
	r := newRig(t, 100)
	day := pendingDay(t, r.db)
	seedSession(t, r.db, 1, day+hourMs)
	c := forcedCap(r, rollTDel)
	callIn(t, r.db, c.evict, chunkRows)
	if left := sessionRowids(t, r.db); left != "" {
		t.Fatalf("session rowids left %q, want none: the cap evicts the session of the pending day", left)
	}
	if n := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'callback'"); n != 1 {
		t.Fatalf("%d callback rows, want 1: the call takes one source", n)
	}
}

// T-U-11: events = raw = 30. A session has its last time before the cutoff.
// It has a callback in the day of the cutoff, and that day is not done. The
// run keeps the session row. Run 2, a day later, counts the day. Then
// aggregate_day has the band of the session, not human. Run 2 deletes the
// row. The request row and the callback go through the writer as one batch. The
// band and the family are set by one UPDATE, as no scoring path sets them. The
// day of the request is counted in run 1, so only the day of the callback is
// checked.
func TestTU11CallbackBandSurvivesEventsEqualRaw(t *testing.T) {
	r, _ := rollRig(t, runSteps(rollTDel, rollTDel, rollTDel, 7, 30, 30)...)
	r.w.clock = func() time.Time { return rollTDel }
	r.writeOK(
		sessEvent(t, event.KindRequest, "s1", "192.0.2.1", "", utc("2027-01-01T05:00:00Z")),
		sessEvent(t, event.KindCallback, "s1", "", "", utc("2027-01-11T05:00:00Z")),
	)
	mustExec(t, r.db, "UPDATE session SET band = 'agent-confirmed', family = 'f' WHERE id = 's1'")
	runOK(t, r)
	if n := count(t, r.db, "SELECT count(*) FROM session WHERE id = 's1'"); n != 1 || callbackDay(t, r.db) != "" {
		t.Fatalf("after run 1: %d session rows, day 2027-01-11 %q; want 1 and none", n, callbackDay(t, r.db))
	}
	next := rollTDel.Add(oneDay)
	runAgain(t, r, runSteps(next, next, next, 7, 30, 30)...)
	if got, want := callbackDay(t, r.db), "2027-01-11|agent-confirmed|f|0|0|1"; got != want {
		t.Fatalf("after run 2: day 2027-01-11 %q, want %q", got, want)
	}
	if n := count(t, r.db, "SELECT count(*) FROM session"); n != 0 {
		t.Fatalf("after run 2: %d session rows, want 0: the day is counted, so the row goes", n)
	}
}
