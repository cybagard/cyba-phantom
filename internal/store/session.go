package store

import (
	"context"
	"database/sql"
	"math"
	"net/netip"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/session"
)

// upsertSession adds a session row. A known session changes only last_seen
// and req_count. The first address, ip_hmac and JA4 stay. A NULL rowid is the
// next rowid of SQLite. A writer with a clock gives the rowid.
const upsertSession = "INSERT INTO session (rowid, id, first_seen, last_seen, ip, ip_hmac, ja4, req_count, band, score) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'human', 0) ON CONFLICT(id) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen), req_count = req_count + excluded.req_count"

// touchSession moves the last time of a known session and makes no row. A
// callback of the batch uses it when the entry has no request or refused row.
const touchSession = "UPDATE session SET last_seen = max(last_seen, ?) WHERE id = ?"

// sessionEntry is what one batch knows of one session. ip and ja4 are the
// values of the first request or refused row of the session in the batch. An
// empty text is absent. first and count come from request and refused rows
// only. last also takes the ts of each callback row. An entry with count 0 has
// callback rows only. It has no first, ip or ja4.
type sessionEntry struct {
	// first is the smallest ts of the counted rows. last is the largest ts of
	// all rows. Both are in unix ms.
	first, last int64
	count       int64
	ip, ja4     string
}

// sessionBatch holds one entry for each session of the batch in progress. It
// has at most maxBatch entries. Only the writer goroutine uses it.
type sessionBatch struct {
	m map[string]sessionEntry
	// onExec runs before each upsert statement and before each last_seen UPDATE
	// of a callback-only entry. A test sets it; nil in production.
	onExec func()
}

// reset empties the map and keeps its memory for the next batch.
func (s *sessionBatch) reset() {
	if s.m == nil {
		s.m = make(map[string]sessionEntry, maxBatch)
	}
	clear(s.m)
}

// add counts a stored row. A request row or a refused row with a session id
// adds to the count. It also moves the first time and the last time. A callback
// row with a session id moves only the last time. It adds no count. It sets no
// first time, address or JA4 text. A callback can come before the first request
// row of its session in the batch. Then the request row sets these values.
// Other kinds add nothing.
func (s *sessionBatch) add(rec event.Record, ip string) {
	if rec.Kind != event.KindRequest && rec.Kind != event.KindRefused && rec.Kind != event.KindCallback {
		return
	}
	if rec.Session == nil {
		return
	}
	e, ok := s.m[*rec.Session]
	if !ok {
		e.last = rec.TS
	}
	e.last = max(e.last, rec.TS)
	if rec.Kind != event.KindCallback {
		if e.count == 0 {
			e.first, e.ip = rec.TS, ip
			if rec.FP != nil && rec.FP.JA4 != nil {
				e.ja4 = *rec.FP.JA4
			}
		}
		e.first, e.count = min(e.first, rec.TS), e.count+1
	}
	s.m[*rec.Session] = e
}

// upsertSessions runs one upsert for each entry of the batch that has a request
// or a refused row. It runs in the transaction tx. The last time of the upsert
// takes the callback rows of the entry too. An entry with callback rows only
// runs an UPDATE of last_seen to the larger value. It makes no row for an
// unknown session, and it takes no rowid from *next. The function prepares
// each statement one time, and only when an entry needs it. A failure is a
// database error. An address that has no key gets the overflow ip_hmac text.
// A writer with a clock gives each upsert the rowid *next, and moves *next
// past it. A known session keeps its row, so the writer skips its value. A
// process gives no value twice. After a restart, a value can come again only
// at or above the floor.
func (w *Writer) upsertSessions(ctx context.Context, tx *sql.Tx, key session.Key, next *int64) error {
	if len(w.sessions.m) == 0 {
		return nil
	}
	var stmt, touch *sql.Stmt
	defer func() {
		if stmt != nil {
			stmt.Close()
		}
		if touch != nil {
			touch.Close()
		}
	}()
	for id, e := range w.sessions.m {
		if e.count == 0 {
			if touch == nil {
				var err error
				if touch, err = tx.PrepareContext(ctx, touchSession); err != nil {
					return fail(writerName, ruleDatabase)
				}
			}
			if w.sessions.onExec != nil {
				w.sessions.onExec()
			}
			if _, err := touch.ExecContext(ctx, e.last, id); err != nil {
				return fail(writerName, ruleDatabase)
			}
			continue
		}
		if stmt == nil {
			var err error
			if stmt, err = tx.PrepareContext(ctx, upsertSession); err != nil {
				return fail(writerName, ruleDatabase)
			}
		}
		var ip, ja4 any // nil is NULL
		hmac := overflowHMAC
		if e.ip != "" {
			ip = e.ip
			if a, err := netip.ParseAddr(e.ip); err == nil {
				if k, ok := event.CounterKey(a); ok {
					hmac = key.IPHMAC(k)
				}
			}
		}
		if e.ja4 != "" {
			ja4 = e.ja4
		}
		if w.sessions.onExec != nil {
			w.sessions.onExec()
		}
		var rowid any // nil is the next rowid of SQLite
		if w.clk != nil {
			if *next == math.MaxInt64 {
				return fail(clockName, ruleStoredClock)
			}
			rowid = *next
			*next++
		}
		if _, err := stmt.ExecContext(ctx, rowid, id, e.first, e.last, ip, hmac, ja4, e.count); err != nil {
			return fail(writerName, ruleDatabase)
		}
	}
	return nil
}
