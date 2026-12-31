package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/sensortime"
)

const (
	// Only the parent test sets the two variables. The helper process runs only
	// if the role variable has the fixed value.
	resetRoleEnv  = "STORE_RESET_TEST_ROLE"
	resetRoleHelp = "helper-process-of-the-reset-kill-test"
	resetStateEnv = "STORE_RESET_TEST_STATE"
	ownerRuleText = "store: state directory must be owned by the user that runs the sensor"
	fullPragma    = "PRAGMA synchronous=FULL"
	normalPragma  = "PRAGMA synchronous=NORMAL"
	resetNewS     = 2000
)

// keyAt is a state with S = 1000 and the next rowids ev and ses.
func keyAt(ev, ses int64) sensortime.State {
	return sensortime.State{S: 1000, BootID: testBootID, BootClock: time.Minute,
		FirstEvent: 1, FirstSession: 1, NextEvent: ev, NextSession: ses}
}

// putKey stores st as the sensor time key.
func putKey(t *testing.T, db *sql.DB, st sensortime.State) {
	t.Helper()
	v, err := st.Encode()
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, metaSetSQL, sensorTimeKey, v)
}

// moved is a step that moves S to resetNewS with jump id 1.
func moved(v ClockView) (sensortime.State, *ResetRow, error) {
	st := v.State
	st.S, st.Jump = resetNewS, sensortime.Jump{ID: 1, Size: 1000, At: resetNewS, FirstEvent: 1, FirstSession: 1}
	st.MaxJumpID = 1
	return st, nil, nil
}

// T-U-30: the reset writes the key with synchronous=FULL before the COMMIT and
// NORMAL after it. A failed FULL pragma changes nothing and calls no step. A
// failed NORMAL pragma after the COMMIT gives an error, and the key is stored.
func TestTU30_ResetClockPragmas(t *testing.T) {
	boom := errors.New("pragma refused")
	for _, c := range []struct {
		name    string
		fail    string // the statement that fails
		wantSeq []string
		stored  bool
	}{
		{"both pragmas", "", []string{fullPragma, "COMMIT", normalPragma}, true},
		{"FULL fails", fullPragma, []string{fullPragma}, false},
		{"NORMAL fails", normalPragma, []string{fullPragma, "COMMIT", normalPragma}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 8)
			putKey(t, r.db, keyAt(1, 1))
			before := dbText(t, r.db)
			var seq []string
			setHook(t, &beforeResetPragma, func(s string) error {
				seq = append(seq, s)
				if s == c.fail {
					return boom
				}
				return nil
			})
			setHook(t, &beforeResetCommit, func(*sql.Tx) { seq = append(seq, "COMMIT") })
			err := ResetClock(context.Background(), r.db, moved)
			if (err != nil) != (c.fail != "") || !slices.Equal(seq, c.wantSeq) {
				t.Fatalf("error %v, statements %q; want %q", err, seq, c.wantSeq)
			}
			if got := r.key().S == resetNewS; got != c.stored || (!c.stored && dbText(t, r.db) != before) {
				t.Fatalf("key stored = %v, want %v; database %q", got, c.stored, dbText(t, r.db))
			}
		})
	}
}

// T-U-30: the view has the largest ids and the row counts of the last jump.
// Each of these changes nothing. A refused step. A jump id at the limit. A
// state that does not encode. An old schema. A missing key. A bad key.
func TestTU30_ResetClockView(t *testing.T) {
	r := newRig(t, 8)
	st := keyAt(3, 2)
	st.Jump = sensortime.Jump{ID: 2, Size: 5, At: 10, FirstEvent: 2, FirstSession: 1}
	st.MaxJumpID = 2
	putKey(t, r.db, st)
	mustExec(t, r.db, insertEv)
	mustExec(t, r.db, insertEv)
	mustExec(t, r.db, insertSes, "a")
	mustExec(t, r.db, "INSERT INTO clock_jump (id, event_from, event_to, session_from, session_to, j, at) VALUES (9, 1, 2, 1, 1, 5, 5)")
	before := dbText(t, r.db)
	var got ClockView
	if err := ResetClock(context.Background(), r.db, func(v ClockView) (sensortime.State, *ResetRow, error) {
		got = v
		return sensortime.State{}, nil, errors.New("step refused")
	}); err == nil || err.Error() != "step refused" {
		t.Fatalf("step error came back as %v", err)
	}
	if got.State != st || got.MaxEvent != 2 || got.MaxSession != 1 || got.MaxJump != 9 || got.JumpEvents != 1 || got.JumpSessions != 1 {
		t.Fatalf("view %+v", got)
	}
	for name, mut := range map[string]func(*sensortime.State){
		"jump id at the limit":    func(s *sensortime.State) { s.Jump.ID, s.MaxJumpID = lastJumpID, lastJumpID },
		"highest id at the limit": func(s *sensortime.State) { s.MaxJumpID = lastJumpID },
		"state not valid":         func(s *sensortime.State) { s.GraceSum = -1 },
	} {
		step := func(v ClockView) (sensortime.State, *ResetRow, error) {
			s, _, _ := moved(v)
			mut(&s)
			return s, nil, nil
		}
		if err := ResetClock(context.Background(), r.db, step); err == nil || dbText(t, r.db) != before {
			t.Fatalf("%s: error %v, database changed %v", name, err, dbText(t, r.db) != before)
		}
	}
	for name, c := range map[string]struct{ sql, want string }{
		"old schema":   {"UPDATE meta SET value = '1' WHERE key = 'schema_version'", "store: database schema is not the newest schema version"},
		"no key":       {"DELETE FROM meta WHERE key = 'sensor_time'", "store: sensor time has no stored value"},
		"bad key":      {"UPDATE meta SET value = 'x' WHERE key = 'sensor_time'", storedText},
		"max event id": {"INSERT INTO event (id, ts, kind) VALUES (" + maxRowid + ", 1, 'request')", storedText},
		"max session rowid": {"INSERT INTO session (rowid, id, first_seen, last_seen, ip_hmac, band) VALUES (" +
			maxRowid + ", 'z', 1, 1, 'h', 'human')", storedText},
	} {
		r := newRig(t, 8)
		putKey(t, r.db, st)
		mustExec(t, r.db, c.sql)
		before := dbText(t, r.db)
		if err := ResetClock(context.Background(), r.db, moved); err == nil || err.Error() != c.want || dbText(t, r.db) != before {
			t.Fatalf("%s: error %v, want %q; database changed %v", name, err, c.want, dbText(t, r.db) != before)
		}
	}
}

// T-U-30: CheckOwner refuses a state directory of another user and an unsafe
// database file. It makes no file and tells if the database file exists.
func TestTU30_CheckOwner(t *testing.T) {
	root, state, _ := newState(t)
	euid := os.Geteuid()
	if _, err := CheckOwner(root, "events.db", euid+1); err == nil || err.Error() != ownerRuleText {
		t.Fatalf("other user: error %v, want %q", err, ownerRuleText)
	}
	if ok, err := CheckOwner(root, "events.db", euid); ok || err != nil {
		t.Fatalf("no database: exists %v, error %v", ok, err)
	}
	if es, _ := os.ReadDir(state); len(es) != 0 {
		t.Fatalf("the checks made %d files", len(es))
	}
	mustOpen(t, root, "events.db").Close()
	if ok, err := CheckOwner(root, "events.db", euid); !ok || err != nil {
		t.Fatalf("database: exists %v, error %v", ok, err)
	}
	if err := os.Chmod(filepath.Join(state, "events.db"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckOwner(root, "events.db", euid); err == nil || !strings.Contains(err.Error(), "events.db") {
		t.Fatalf("mode 0640: error %v", err)
	}
}

// T-U-30: the helper process starts a reset and kills itself with SIGKILL after
// the key write and before the COMMIT. Without the role variable, it skips.
func TestTU30_ResetClockKillHelper(t *testing.T) {
	if os.Getenv(resetRoleEnv) != resetRoleHelp {
		t.Skip("helper process of TestTU30_ResetClockKill")
	}
	root, err := os.OpenRoot(os.Getenv(resetStateEnv))
	if err != nil {
		t.Fatal(err)
	}
	db := mustOpen(t, root, "events.db")
	beforeResetCommit = func(tx *sql.Tx) {
		// The transaction must hold the new key now. Else exit 3, not a kill.
		var key string
		if tx.QueryRow(readSensorTime).Scan(&key) != nil {
			os.Exit(3)
		}
		if st, err := sensortime.Decode(key); err != nil || st.S != resetNewS {
			os.Exit(3)
		}
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
	err = ResetClock(context.Background(), db, moved)
	t.Fatalf("the helper process was not killed: %v", err)
}

// T-U-30: a kill between the key write and the COMMIT leaves the old key and
// rows, and the same files.
func TestTU30_ResetClockKill(t *testing.T) {
	root, state, _ := newState(t)
	db := mustOpen(t, root, "events.db")
	if err := Migrate(db, "origin"); err != nil {
		t.Fatal(err)
	}
	putKey(t, db, keyAt(2, 1))
	mustExec(t, db, insertEv)
	before := dbText(t, db)
	db.Close()
	names := dirNames(t, state)
	file := filepath.Join(state, "events.db")
	old, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTU30_ResetClockKillHelper$")
	cmd.Env = append(os.Environ(), resetRoleEnv+"="+resetRoleHelp, resetStateEnv+"="+state)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("helper error %v, output:\n%s", err, out)
	}
	if got := dirNames(t, state); !slices.Equal(got, names) {
		t.Fatalf("files after the kill %q, want %q", got, names)
	}
	db = mustOpen(t, root, "events.db")
	defer db.Close()
	if got := dbText(t, db); got != before {
		t.Fatalf("database after the kill %q, want %q", got, before)
	}
	if now, _ := os.ReadFile(file); string(now) != string(old) {
		t.Fatal("the database file changed")
	}
}

// dirNames gives the names of the files in dir. It leaves out -wal and -shm
// files. The store makes them at the open and a kill can leave them. The
// caller checks the database content.
func dirNames(t *testing.T, dir string) (names []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if n := e.Name(); !strings.HasSuffix(n, "-wal") && !strings.HasSuffix(n, "-shm") {
			names = append(names, n)
		}
	}
	return names
}

// T-U-30: a BEGIN that fails gives an error. The database does not change, and
// the call does not hang. The hook cancels the context before the BEGIN.
func TestTU30_ResetClockBeginFails(t *testing.T) {
	r := newRig(t, 8)
	putKey(t, r.db, keyAt(1, 1))
	before := dbText(t, r.db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	setHook(t, &beforeResetBegin, func() { cancel() })
	if err := ResetClock(ctx, r.db, moved); err == nil || dbText(t, r.db) != before {
		t.Fatalf("error %v; database changed %v", err, dbText(t, r.db) != before)
	}
}

// rowStep is a step with a reset row of id, an empty range and j = -5. The new
// state has the highest id maxID and no jump record.
func rowStep(id, maxID int64) func(ClockView) (sensortime.State, *ResetRow, error) {
	return func(v ClockView) (sensortime.State, *ResetRow, error) {
		st := v.State
		st.S, st.Jump, st.MaxJumpID = resetNewS, sensortime.Jump{}, maxID
		return st, &ResetRow{ID: id, EventFrom: 3, EventTo: 2, SessionFrom: 3, SessionTo: 2, J: -5}, nil
	}
}

// T-U-30: the reset row id is above the largest clock_jump id. It is above the
// jump id and the highest id of the old state. It is below lastJumpID, and
// equal to the highest id of the new state. For each bound, the test has the
// nearest id that the call refuses and the nearest id that it accepts. A
// refusal changes nothing. An accepted row has the reset value for `at`, and
// is in the transaction of the key.
func TestTU30_ResetClockRowBounds(t *testing.T) {
	for _, c := range []struct {
		name                      string
		jumpID, maxID, id, newMax int64
		ok                        bool
	}{
		{"id equals the largest row id", 2, 4, 9, 9, false},
		{"id below the largest row id", 2, 4, 8, 8, false},
		{"id above the largest row id", 2, 4, 10, 10, true},
		{"id equals the jump id", 20, 4, 20, 20, false},
		{"id above the jump id", 20, 4, 21, 21, true},
		{"id equals the old highest id", 2, 30, 30, 30, false},
		{"id above the old highest id", 2, 30, 31, 31, true},
		{"new highest id below the id", 2, 4, 10, 9, false},
		{"new highest id above the id", 2, 4, 10, 11, false},
		{"id at the limit", 2, 4, lastJumpID, lastJumpID, false},
		{"id below the limit", 2, 4, lastJumpID - 1, lastJumpID - 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 8)
			st := keyAt(3, 2)
			st.Jump = sensortime.Jump{ID: c.jumpID, Size: 5, At: 10, FirstEvent: 2, FirstSession: 1}
			st.MaxJumpID = max(c.maxID, c.jumpID)
			putKey(t, r.db, st)
			mustExec(t, r.db, "INSERT INTO clock_jump (id, event_from, event_to, session_from, session_to, j, at) VALUES (9, 1, 2, 1, 1, 5, 5)")
			before := dbText(t, r.db)
			var inTx int
			setHook(t, &beforeResetCommit, func(tx *sql.Tx) {
				tx.QueryRow("SELECT count(*) FROM clock_jump WHERE id = ?", c.id).Scan(&inTx)
			})
			err := ResetClock(context.Background(), r.db, rowStep(c.id, c.newMax))
			after := dbText(t, r.db)
			if !c.ok {
				if err == nil || after != before || inTx != 0 {
					t.Fatalf("error %v, row seen in the transaction %d, database changed %v", err, inTx, after != before)
				}
				return
			}
			want := "9,1,2,1,1,5,5 " + strconv.FormatInt(c.id, 10) + ",3,2,3,2,-5,9223372036854775807"
			if got := jumpRows(t, r.db); err != nil || inTx != 1 || got != want {
				t.Fatalf("error %v, row seen in the transaction %d, rows %q, want %q", err, inTx, got, want)
			}
			if k := r.key(); k.S != resetNewS || k.MaxJumpID != c.id || k.Jump.ID != 0 {
				t.Fatalf("key %+v", k)
			}
		})
	}
}

// T-U-30: the reset row gives its j to each row of its range, with no test of
// the row time. A grace row of the same range keeps its test. So a row before
// the jump has the net of the two: J - d.
func TestTU30_ResetClockRowCorrection(t *testing.T) {
	r := newRig(t, 8)
	st := keyAt(6, 1)
	st.Jump, st.MaxJumpID = sensortime.Jump{ID: 7, Size: 100, At: 100, FirstEvent: 2, FirstSession: 1}, 7
	putKey(t, r.db, st)
	mustExec(t, r.db, "INSERT INTO clock_jump (id, event_from, event_to, session_from, session_to, j, at) VALUES (7, 2, 5, 3, 2, 100, 1000)")
	step := func(v ClockView) (sensortime.State, *ResetRow, error) {
		s, _, _ := rowStep(8, 8)(v)
		return s, &ResetRow{ID: 8, EventFrom: 2, EventTo: 5, SessionFrom: 3, SessionTo: 2, J: -40}, nil
	}
	if err := ResetClock(context.Background(), r.db, step); err != nil {
		t.Fatal(err)
	}
	tx, err := r.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	js, err := eventRows.sums(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(js.segs, segment{2, 5, -40}) || len(js.grace) != 1 || js.grace[0].j != 100 || js.grace[0].at != 1000 {
		t.Fatalf("segments %+v, grace rows %+v; want -40 on 2 to 5 and the grace row with j 100", js.segs, js.grace)
	}
}

// correctedTimes gives the corrected time of each event row. It is the stored
// ts plus the sum of j. The store reads the sum for the rowid and the ts.
func correctedTimes(t *testing.T, db *sql.DB) map[int64]int64 {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	js, err := eventRows.sums(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query("SELECT id, ts FROM event ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, ts int64
		if err := rows.Scan(&id, &ts); err != nil {
			t.Fatal(err)
		}
		out[id] = ts
		if js != nil {
			out[id] += js.sum(id, ts)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// resetBack runs a reset (a) at the store level. S goes to newS. The jump
// record clears. The reset row has id 2, the event rows from to to, and j.
func resetBack(t *testing.T, r *rig, newS, from, to, j int64) {
	t.Helper()
	err := ResetClock(context.Background(), r.db, func(v ClockView) (sensortime.State, *ResetRow, error) {
		st := v.State
		st.S, st.GraceSum, st.Jump, st.MaxJumpID = newS, 0, sensortime.Jump{}, 2
		return st, &ResetRow{ID: 2, EventFrom: from, EventTo: to, SessionFrom: 1, SessionTo: 0, J: j}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// T-U-30 (AC1): a start jump of +40 days, then 15 days of rows. Reset (a)
// moves S back by 40 days. Each row of the jump has its true time as corrected
// time: the stored ts minus 40 days. Rows before the jump keep their time.
// The event delete has a cutoff in the 15 days. It removes the rows that are
// older than the cutoff by true time, and no other row.
func TestTU30_ResetClockUndoesAStartJump(t *testing.T) {
	const day = int64(24 * time.Hour / time.Millisecond)
	s0 := wall0 + 5*day // S before the jump
	r := newRig(t, 8)
	st := keyAt(18, 1)
	st.S = s0 + 55*day // 40 days of jump and 15 days of run
	st.Jump = sensortime.Jump{ID: 1, Size: 40 * day, At: s0 + 40*day, FirstEvent: 3, FirstSession: 1}
	st.MaxJumpID = 1
	putKey(t, r.db, st)
	ins := "INSERT INTO event (id, ts, kind) VALUES (?, ?, 'request')"
	mustExec(t, r.db, ins, 1, s0-2*day)
	mustExec(t, r.db, ins, 2, s0-day)
	for k := range int64(15) {
		mustExec(t, r.db, ins, 3+k, s0+40*day+k*day) // true time s0 + k days
	}
	resetBack(t, r, s0+15*day, 3, 17, -40*day)
	if k := r.key(); k.S != s0+15*day || k.Jump.ID != 0 || k.MaxJumpID != 2 {
		t.Fatalf("key %+v; want S back by 40 days", k)
	}
	got := correctedTimes(t, r.db)
	if got[1] != s0-2*day || got[2] != s0-day {
		t.Fatalf("rows before the jump %d and %d, want %d and %d", got[1], got[2], s0-2*day, s0-day)
	}
	for k := range int64(15) {
		if got[3+k] != s0+k*day {
			t.Fatalf("row %d has corrected time %d, want its true time %d", 3+k, got[3+k], s0+k*day)
		}
	}
	// The cutoff is 5 days and 1 hour after s0. The 2 rows before the jump and
	// the rows with true time of days 0 to 5 are older. That is 8 rows.
	eventDeleteAt(t, r, s0+5*day+int64(time.Hour/time.Millisecond))
	if n := count(t, r.db, "SELECT count(*) FROM event"); n != 9 {
		t.Fatalf("%d event rows left, want 9", n)
	}
	if n := count(t, r.db, "SELECT min(id) FROM event"); n != 9 {
		t.Fatalf("the oldest row left has id %d, want 9", n)
	}
}

// T-U-30 (AC2): a grace jump J with its clock_jump row, rows before the jump
// and rows after it. Reset (a) with d adds -d to each row of the boot. A row
// before the jump nets J - d. A row after the jump nets -d.
func TestTU30_ResetClockUndoesAGraceJump(t *testing.T) {
	const hour = int64(time.Hour / time.Millisecond)
	const jump, d = 5 * hour, 2 * hour
	at := wall0 + 100*hour
	r := newRig(t, 8)
	st := keyAt(9, 1)
	st.S = at + hour
	st.Jump = sensortime.Jump{ID: 1, Size: jump, At: at, FirstEvent: 1, FirstSession: 1}
	st.MaxJumpID = 1
	putKey(t, r.db, st)
	mustExec(t, r.db, "INSERT INTO clock_jump (id, event_from, event_to, session_from, session_to, j, at) VALUES (1, 1, 4, 1, 0, ?, ?)", jump, at)
	ins := "INSERT INTO event (id, ts, kind) VALUES (?, ?, 'request')"
	for k := range int64(4) {
		// Rows 1 to 4 have a ts below at. Rows 5 to 8 have a ts above at.
		mustExec(t, r.db, ins, 1+k, at-(4-k)*hour/2)
		mustExec(t, r.db, ins, 5+k, at+(1+k)*hour/10)
	}
	before := correctedTimes(t, r.db)
	if before[1] != at-2*hour+jump || before[5] != at+hour/10 {
		t.Fatalf("before the reset: row 1 %d, row 5 %d", before[1], before[5])
	}
	resetBack(t, r, at+hour-d, 1, 8, -d)
	got := correctedTimes(t, r.db)
	for k := range int64(4) {
		if w := at - (4-k)*hour/2 + jump - d; got[1+k] != w {
			t.Fatalf("row %d before the jump: corrected time %d, want %d (J - d)", 1+k, got[1+k], w)
		}
		if w := at + (1+k)*hour/10 - d; got[5+k] != w {
			t.Fatalf("row %d after the jump: corrected time %d, want %d (-d)", 5+k, got[5+k], w)
		}
	}
}

// T-U-30: with 4096 clock_jump rows, the reset adds its row. The cap of the
// writer does not apply to it.
func TestTU30_ResetClockRowAtTheCap(t *testing.T) {
	r := newRig(t, 8)
	st := keyAt(1, 1)
	st.MaxJumpID = maxJumpRows
	putKey(t, r.db, st)
	mustExec(t, r.db, "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < "+strconv.Itoa(maxJumpRows)+
		") INSERT INTO clock_jump SELECT n, 3, 2, 3, 2, 1, 1 FROM c")
	if err := ResetClock(context.Background(), r.db, rowStep(maxJumpRows+1, maxJumpRows+1)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, r.db, "SELECT count(*) FROM clock_jump"); n != maxJumpRows+1 {
		t.Fatalf("%d clock_jump rows, want %d", n, maxJumpRows+1)
	}
}

// T-U-30: a reset row, then the delete of the 90-day step, then a restart and
// a new jump. The new jump id is above the id of the deleted reset row.
func TestTU30_ResetClockRowIDSurvivesTheDelete(t *testing.T) {
	r := newRig(t, 8)
	st := keyAt(1, 1)
	st.Jump, st.MaxJumpID = sensortime.Jump{ID: 4, Size: 5, At: 10, FirstEvent: 1, FirstSession: 1}, 4
	putKey(t, r.db, st)
	if err := ResetClock(context.Background(), r.db, rowStep(5, 5)); err != nil {
		t.Fatal(err)
	}
	// The known id is the id of the reset row, so the step deletes that row.
	known := int64(5)
	if n := call(t, r.db, newJumpExpireStep(&known), 10); n != 1 {
		t.Fatalf("the 90-day step deleted %d rows, want 1", n)
	}
	if n := count(t, r.db, "SELECT count(*) FROM clock_jump"); n != 0 {
		t.Fatalf("%d clock_jump rows after the delete", n)
	}
	if err := r.w.StartClock((&fakeSrc{}).source()); err != nil {
		t.Fatal(err)
	}
	if k := r.key(); k.Jump.ID < 6 || k.MaxJumpID != k.Jump.ID {
		t.Fatalf("key after the restart %+v; want a jump id above 5", k)
	}
}
