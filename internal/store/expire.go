package store

import (
	"context"
	"database/sql"
	"math"
	"time"
)

// These statements delete old rows (SEC-39). Each one picks the rowids in a
// subquery with LIMIT, through an index, so a chunk reads no other row.
// deleteEventSQL uses event_ts. deleteTokenSQL uses token_first_cb: a token
// with no callback has a NULL first_cb_at, and it is not deleted. The session
// statement names the four bands, so it uses session_band_last. The counter
// statement uses the primary key, and its cutoff is a UTC date text.
const (
	deleteEventSQL   = "DELETE FROM event WHERE id IN (SELECT id FROM event WHERE ts < ? LIMIT ?)"
	deleteTokenSQL   = "DELETE FROM token WHERE rowid IN (SELECT rowid FROM token WHERE first_cb_at < ? LIMIT ?)"
	deleteSessionSQL = "DELETE FROM session WHERE rowid IN (SELECT rowid FROM session WHERE " +
		"band IN ('human', 'crawler', 'agent-likely', 'agent-confirmed') AND last_seen < ? LIMIT ?)"
	deleteCounterSQL = "DELETE FROM ip_counter WHERE rowid IN (SELECT rowid FROM ip_counter WHERE day < ? LIMIT ?)"

	// deleteEventIDsSQL deletes the event rows of a JSON array of rowids. The
	// cursor reads of the event delete and of the raw delete give the rowids.
	deleteEventIDsSQL = "DELETE FROM event WHERE id IN (SELECT value FROM json_each(?))"

	// deleteJumpSQL deletes each clock_jump row that holds no row. Its event
	// range has no event row, and its session range has no session row. A range
	// with its start after its end holds no row. Each probe is a rowid search.
	// The first value is the largest id that the statement can delete. A row of
	// the running process has a larger id.
	deleteJumpSQL = "DELETE FROM clock_jump WHERE id IN (SELECT id FROM clock_jump AS c WHERE c.id <= ? AND " +
		"NOT EXISTS (SELECT 1 FROM event WHERE id BETWEEN c.event_from AND c.event_to) AND " +
		"NOT EXISTS (SELECT 1 FROM session WHERE rowid BETWEEN c.session_from AND c.session_to) LIMIT ?)"
)

// eventRead is the cursor read of the event delete. It uses event_ts.
var eventRead = cursorRead("event", "id", "ts", "event_ts", "", "")

// The configuration keeps the days of the events in the range 1 to 90.
const expireMaxDays = 90

// This is the cost of one deleted session row. A row has a random ip_hmac and
// four fingerprint columns. At 4 million such rows, a chunk of 1 000 rows took
// more than the 100 ms of SEC-39. Thus a chunk takes at most limit / cost rows.
const sessionExpireCost = 4

// newExpireStep returns the step that runs the delete statement q with the
// cutoff for days. A row costs `cost` of the limit, as in the roll-up step.
// Each call deletes at most limit / cost rows. It returns `limit` when it took
// the most rows, and cost x rows otherwise. With a limit below the cost, it
// runs no statement and returns `limit`. With bad parameters, the step runs no
// statement and returns an error.
func newExpireStep(q string, cost int, tDel time.Time, days int) retentionStep {
	return newGatedExpireStep(q, cost, tDel, days, nil)
}

// newGatedExpireStep is newExpireStep with a gate. The gate gets the cutoff
// of each chunk, in the transaction of the chunk. It returns the cutoff that
// the chunk uses. A nil gate keeps the cutoff.
func newGatedExpireStep(q string, cost int, tDel time.Time, days int,
	gate func(context.Context, *sql.Tx, int64) (int64, error)) retentionStep {
	cutoff, ok := retentionCutoff(tDel, days, expireMaxDays)
	if !ok {
		return rollupRefused
	}
	return func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		most := limit / cost
		if most == 0 {
			return limit, nil
		}
		cut := cutoff
		if gate != nil {
			var err error
			if cut, err = gate(ctx, tx, cutoff); err != nil {
				return 0, err
			}
		}
		n, err := execCount(ctx, tx, memDeleted, q, cut, most)
		if err != nil {
			return 0, err
		}
		if n == most {
			return limit, nil
		}
		return cost * n, nil
	}
}

// newEventExpireStep deletes the event rows of each kind with ts before the
// cutoff (SEC-39). days is store.retention_days.events. The day step has a day
// in progress or a next day (see rollupWorkDay). A chunk keeps each row with a
// stored ts at or after the start of that day. This holds for each sum of j.
// The day step can stop early with a request row left. With no day in
// progress and no next day, this rule keeps no row.
//
// With no clock_jump range, the step runs the plain statement with the cutoff
// capped at that start. The behavior is the same as before the correction.
// With a range, the step reads event_ts after a cursor (see corrected). A row
// in an event range of a clock_jump row has its ts with the correction of that
// row (ADR-043). The read ends at the cutoff minus the smallest sum, or at that
// start, whichever is earlier.
func newEventExpireStep(tDel time.Time, days int) retentionStep {
	plain := newGatedExpireStep(deleteEventSQL, 1, tDel, days, rollupGate)
	cutoff, ok := retentionCutoff(tDel, days, expireMaxDays)
	if !ok {
		return plain
	}
	return (&corrected{
		kind: eventRows, cutoff: cutoff, plain: plain, act: deleteEventIDsSQL, mem: memDeleted,
		gate:  rollupGateEnd,
		reads: []*indexRead{newIndexRead(eventRead)},
	}).step()
}

// rollupGate returns the earlier of the cutoff and the start of the day of
// rollupWorkDay. The event delete and the session delete of the retention run
// use it. The day step reads the band of the session of each callback. So a
// session row stays until the day of its last callback is counted.
func rollupGate(ctx context.Context, tx *sql.Tx, cutoff int64) (int64, error) {
	start, ok, err := rollupWorkDay(ctx, tx)
	if err != nil || !ok {
		return cutoff, err
	}
	return min(cutoff, start), nil
}

// rollupGateEnd is rollupGate with no cutoff: the gate of the corrected path,
// which applies its own cutoff.
func rollupGateEnd(ctx context.Context, tx *sql.Tx) (int64, error) {
	return rollupGate(ctx, tx, math.MaxInt64)
}

// newTokenExpireStep deletes the token rows with first_cb_at before the cutoff
// (SEC-39). days is store.retention_days.events. A token row has no rowid
// range in clock_jump, so its cutoff is S minus the days, with no correction.
func newTokenExpireStep(tDel time.Time, days int) retentionStep {
	return newExpireStep(deleteTokenSQL, 1, tDel, days)
}

// newSessionExpireStep deletes the session rows with last_seen before the
// cutoff (SEC-39). The event rows of a session stay: they go by their own ts.
// days is store.retention_days.events. The step makes no clock_jump correction.
// The DB cap and the pause run use it. The cap evicts by the stored day, and a
// correction would keep rows that the cap evicts. The step has no roll-up gate
// either. The cap must be able to meet its target. So it can evict a session
// row while a callback day is not counted yet. The retention run uses
// newJumpSessionExpireStep, which has the gate (see rollupGate).
func newSessionExpireStep(tDel time.Time, days int) retentionStep {
	return newExpireStep(deleteSessionSQL, sessionExpireCost, tDel, days)
}

// sessionBands are the four bands of a session row. The session delete reads
// session_band_last for each of them.
var sessionBands = []string{"human", "crawler", "agent-likely", "agent-confirmed"}

// sessionRead is the cursor read of the session delete. It uses
// session_band_last, with the band as the lead value.
var sessionRead = cursorRead("session", "rowid", "last_seen", "session_band_last", "band = ? AND ", "")

// deleteSessionIDsSQL deletes the session rows of a JSON array of rowids.
const deleteSessionIDsSQL = "DELETE FROM session WHERE rowid IN (SELECT value FROM json_each(?))"

// newJumpSessionExpireStep is newSessionExpireStep with the clock_jump
// correction (ADR-043). The retention run uses it. With no clock_jump range, it
// runs the plain statement. With a range, it reads session_band_last after a
// cursor for each band (see corrected). The time of an entry is last_seen. A
// grace row gives its j only when last_seen is before its `at`. A session seen
// again after the jump has a right last_seen, so it takes no j.
//
// In both paths the cutoff of each chunk is also capped by rollupGate. It is
// not later than the start of the day that the day step works on next. A
// session row stays until the callbacks of its last day are counted with its
// band. The cap and the pause run do not use this step (see
// newSessionExpireStep).
//
// A row costs sessionExpireCost of the limit, as in the plain step. A call
// reads at most limit / cost entries, so it deletes at most that many rows. It
// returns `limit` when it read the most entries, and cost x entries otherwise.
// With a limit below the cost, it runs no statement and returns `limit`.
func newJumpSessionExpireStep(tDel time.Time, days int) retentionStep {
	cutoff, ok := retentionCutoff(tDel, days, expireMaxDays)
	if !ok {
		return rollupRefused
	}
	c := &corrected{
		kind: sessionRows, cutoff: cutoff, act: deleteSessionIDsSQL, mem: memDeleted,
		plain: newGatedExpireStep(deleteSessionSQL, 1, tDel, days, rollupGate),
		gate:  rollupGateEnd,
	}
	for _, band := range sessionBands {
		c.reads = append(c.reads, newIndexRead(sessionRead, band))
	}
	inner := c.step()
	return func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		most := limit / sessionExpireCost
		if most == 0 {
			return limit, nil
		}
		n, err := inner(ctx, tx, most)
		if err != nil {
			return 0, err
		}
		if n >= most {
			return limit, nil
		}
		return sessionExpireCost * n, nil
	}
}

// newJumpExpireStep returns the step that deletes the clock_jump rows with no
// row in their two ranges (ADR-043). The schedule puts it after the event and
// session deletes. Each call deletes at most `limit` rows and returns their
// count. A count below `limit` means that no such row is left.
//
// The step does not delete a row of the running process: a row with an id
// above *known. StartClock sets *known to the largest id at its start, before
// Run starts. The steps run in the writer goroutine, after that write, and
// nothing writes *known again. So the read needs no lock. A grace row can have
// empty ranges until the writer stores a row in flight (see moveEnds). A nil
// known protects no row: a writer with no StartClock call has no such rows.
func newJumpExpireStep(known *int64) retentionStep {
	return func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		keep := int64(math.MaxInt64)
		if known != nil {
			keep = *known
		}
		return execCount(ctx, tx, memDeleted, deleteJumpSQL, keep, limit)
	}
}

// newCounterDeleteStep returns the step that deletes the ip_counter rows with
// day before the UTC date of the cutoff (SEC-39). The cutoff is tDel minus
// `days` x 24 h. The retention run gives S as tDel, with days from
// store.retention_days.raw. With days = 1, the DB cap sets the cutoff to the
// end of a UTC day (see dayCut).
// A row of the date of the cutoff stays. An ip_counter row has no rowid range
// in clock_jump, so it has no correction. Each call deletes at most `limit`
// rows and returns their count. With days outside 1 to 30, or a zero tDel, the
// step runs no statement and returns an error.
func newCounterDeleteStep(tDel time.Time, days int) retentionStep {
	cutoff, ok := rollupCutoff(tDel, days)
	if !ok {
		return rollupRefused
	}
	date := time.UnixMilli(cutoff).UTC().Format(dayLayout)
	return func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		return execCount(ctx, tx, memDeleted, deleteCounterSQL, date, limit)
	}
}
