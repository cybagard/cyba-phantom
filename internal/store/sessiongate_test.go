package store

import (
	"database/sql"
	"testing"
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

// T-U-11: tier 2 of the DB cap and the pause run use newSessionExpireStep.
// It has no gate. It evicts a session row before its cutoff while a callback
// day is pending. So the cap can reach its target.
func TestTU11CapSessionEvictionIgnoresThePendingDay(t *testing.T) {
	db := migrated(t)
	day := pendingDay(t, db)
	seedSession(t, db, 1, day+hourMs)
	seedSession(t, db, 2, rollCutoff(90))
	call(t, db, newSessionExpireStep(rollTDel, 90), 1000)
	if left := sessionRowids(t, db); left != "2" {
		t.Fatalf("session rowids left %q, want 2: the cap step evicts the session of the pending day", left)
	}
}

// T-U-11: events = raw = 30. A session has its last time before the cutoff.
// It has a callback in the day of the cutoff, and that day is not done. The
// run keeps the session row. Run 2, a day later, counts the day. Then
// aggregate_day has the band of the session, not human. Run 2 deletes the
// row.
func TestTU11CallbackBandSurvivesEventsEqualRaw(t *testing.T) {
	r, _ := rollRig(t, runSteps(rollTDel, rollTDel, rollTDel, 7, 30, 30)...)
	cb := utc("2027-01-11T05:00:00Z")
	mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band, family) VALUES ('s1', ?, ?, 'h', 'agent-confirmed', 'f')", cb-1000, cb)
	addEvents(t, r.db, "callback", 2, cb, 1000, "s1", "a")
	runOK(t, r)
	if n := count(t, r.db, "SELECT count(*) FROM session WHERE id = 's1'"); n != 1 || aggregates(t, r.db) != "" {
		t.Fatalf("after run 1: %d session rows, aggregates %q; want 1 and none", n, aggregates(t, r.db))
	}
	next := rollTDel.Add(oneDay)
	runAgain(t, r, runSteps(next, next, next, 7, 30, 30)...)
	if got, want := aggregates(t, r.db), "2027-01-11|a|agent-confirmed|f|0|0|2"; got != want {
		t.Fatalf("after run 2: aggregates %q, want %q", got, want)
	}
	if n := count(t, r.db, "SELECT count(*) FROM session"); n != 0 {
		t.Fatalf("after run 2: %d session rows, want 0: the day is counted, so the row goes", n)
	}
}
