package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
func moved(v ClockView) (sensortime.State, error) {
	st := v.State
	st.S, st.Jump = resetNewS, sensortime.Jump{ID: 1, Size: 1000, At: resetNewS, FirstEvent: 1, FirstSession: 1}
	st.MaxJumpID = 1
	return st, nil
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
	if err := ResetClock(context.Background(), r.db, func(v ClockView) (sensortime.State, error) {
		got = v
		return sensortime.State{}, errors.New("step refused")
	}); err == nil || err.Error() != "step refused" {
		t.Fatalf("step error came back as %v", err)
	}
	if got.State != st || got.MaxEvent != 2 || got.MaxSession != 1 || got.MaxJump != 9 || got.JumpEvents != 1 || got.JumpSessions != 1 {
		t.Fatalf("view %+v", got)
	}
	for name, mut := range map[string]func(*sensortime.State){
		"jump id at the limit": func(s *sensortime.State) { s.Jump.ID, s.MaxJumpID = lastJumpID, lastJumpID },
		"state not valid":      func(s *sensortime.State) { s.GraceSum = -1 },
	} {
		step := func(v ClockView) (sensortime.State, error) {
			s, _ := moved(v)
			mut(&s)
			return s, nil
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
