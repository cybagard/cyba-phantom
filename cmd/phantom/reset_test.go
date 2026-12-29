package main

import (
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/sensortime"
	"github.com/cybagard/cyba-phantom/internal/store"
)

const (
	resetBootA = "33333333-3333-4333-8333-333333333333"
	resetBootB = "44444444-4444-4444-8444-444444444444"
	resetHour  = int64(3600000)
)

// resetWall is the wall clock of each reset test.
var resetWall = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

// resetFx is a state directory with a database, a stored key and a config.
type resetFx struct {
	t        *testing.T
	p        startParams
	cfg      string
	boot     time.Duration
	id       string
	out, err strings.Builder
}

// newResetFx makes a state directory of mode 0700 with a store.lock, and a
// database with 3 events, 2 sessions, one clock_jump row (id 7) and the stored
// key. The key has S = wall - gap, the boot id resetBootA, the boot clock 10 min
// and the last jump id 3. mut changes the key before it is stored. The fixture
// sets the clock seams: the same boot, 12 min of boot clock.
func newResetFx(t *testing.T, gap int64, mut func(*sensortime.State)) *resetFx {
	t.Helper()
	f := &resetFx{t: t, p: testParams(t, "events.db"), cfg: writeFile(t, validBody(t)), boot: 12 * time.Minute, id: resetBootA}
	st := sensortime.State{
		S: resetWall.UnixMilli() - gap, BootID: resetBootA, BootClock: 10 * time.Minute,
		FirstEvent: 1, FirstSession: 1, CatchUp: 500, NextEvent: 2, NextSession: 1,
		Jump: sensortime.Jump{ID: 3, Size: 50, At: 100, FirstEvent: 2, FirstSession: 1},
	}
	if mut != nil {
		mut(&st)
	}
	v, err := st.Encode()
	mustOK(t, err)
	withState(t, f.p, "events.db", func(db *sql.DB) {
		for range 3 {
			mustExec(t, db, "INSERT INTO event (ts, kind) VALUES (1, 'request')")
		}
		for _, id := range []string{"a", "b"} {
			mustExec(t, db, "INSERT INTO session (id, first_seen, last_seen, ip_hmac, band) VALUES (?, 1, 1, 'h', 'human')", id)
		}
		mustExec(t, db, "INSERT INTO clock_jump (id, event_from, event_to, session_from, session_to, j, at) VALUES (7, 1, 2, 1, 1, 5, 5)")
		mustExec(t, db, "INSERT INTO meta (key, value) VALUES ('sensor_time', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", v)
	})
	mustOK(t, os.WriteFile(filepath.Join(f.p.Root, "store.lock"), nil, 0o600))
	oldRoot, oldSrc, oldEUID := resetRoot, resetSource, resetEUID
	t.Cleanup(func() { resetRoot, resetSource, resetEUID = oldRoot, oldSrc, oldEUID })
	resetRoot = f.p.Root
	resetSource = func() sensortime.Source {
		return sensortime.Source{
			Wall:      func() time.Time { return resetWall },
			BootClock: func() (time.Duration, error) { return f.boot, nil },
			BootID:    func() (string, error) { return f.id, nil },
		}
	}
	return f
}

// run runs "phantom clock reset" with the flag value n, or with no flag for -1.
func (f *resetFx) run(n int) int {
	f.t.Helper()
	args := []string{"clock", "reset", f.cfg}
	if n >= 0 {
		args = []string{"clock", "reset", "--forward-hours", strconv.Itoa(n), f.cfg}
	}
	f.out.Reset()
	f.err.Reset()
	return run(args, nil, &f.out, &f.err)
}

// state gives the file listing and each row of the database, the key too.
func (f *resetFx) state() (s string) {
	f.t.Helper()
	withState(f.t, f.p, "events.db", func(db *sql.DB) { s = dumpRows(f.t, db) })
	return listing(f.t, f.p.Root) + s
}

// key gives the stored key.
func (f *resetFx) key() sensortime.State {
	f.t.Helper()
	st, err := sensortime.Decode(storedKey(f.t, f.p))
	mustOK(f.t, err)
	return st
}

// tables gives the event, session and clock_jump rows as text.
func (f *resetFx) tables() (s string) {
	f.t.Helper()
	withState(f.t, f.p, "events.db", func(db *sql.DB) {
		for _, q := range []string{
			"SELECT group_concat(id||','||ts||','||kind, ' ') FROM event",
			"SELECT group_concat(id||','||first_seen||','||last_seen, ' ') FROM session",
			"SELECT group_concat(id||','||event_from||','||event_to||','||session_from||','||session_to||','||j||','||at, ' ') FROM clock_jump",
		} {
			var v sql.NullString
			mustOK(f.t, db.QueryRow(q).Scan(&v))
			s += v.String + "#"
		}
	})
	return s
}

// refused checks exit 1, the stderr line, and no change of the state.
func (f *resetFx) refused(code int, line string, before string) {
	f.t.Helper()
	if code != 1 || f.err.String() != line+"\n" {
		f.t.Errorf("exit %d, stderr %q; want exit 1 and %q", code, f.err.String(), line)
	}
	if got := f.state(); got != before {
		f.t.Errorf("the state changed:\nbefore %q\nafter  %q", before, got)
	}
}

// T-U-30: the wall clock 3 days back (stored S after the wall) refuses, with or
// without the flag, and changes nothing.
func TestTU30_ResetStoredAfterWall(t *testing.T) {
	for _, c := range []struct {
		gap int64
		n   int
	}{{-72 * resetHour, -1}, {-72 * resetHour, 0}, {-72 * resetHour, 72}, {-resetHour / 2, 0}, {0, 0}} {
		f := newResetFx(t, c.gap, nil)
		before := f.state()
		f.refused(f.run(c.n), "phantom: clock reset: the stored time is not before the wall clock; nothing is changed", before)
	}
}

// T-U-30: a reset moves S to the wall clock, changes no row time, and stores the
// new jump, U = 0 and the new boot fields. It prints the last jump, the gap and
// the size of the move.
func TestTU30_ResetForward(t *testing.T) {
	gap := 5*resetHour + resetHour/2
	f := newResetFx(t, gap, nil)
	rows := f.tables()
	wall := resetWall.UnixMilli()
	if code := f.run(5); code != 0 || f.err.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	want := "phantom: clock reset: last forward jump: id 3, size 50 ms, at 100 ms, event rows 2, session rows 2\n" +
		fmt.Sprintf("phantom: clock reset: stored time %d ms, wall clock %d ms, wall clock minus stored time %d ms (5 hours)\n", wall-gap, wall, gap) +
		fmt.Sprintf("phantom: clock reset: moved %d ms, kind reset\n", gap)
	if f.out.String() != want {
		t.Errorf("stdout %q, want %q", f.out.String(), want)
	}
	wantKey := sensortime.State{
		S: wall, BootID: resetBootA, BootClock: 12 * time.Minute, FirstEvent: 1, FirstSession: 1, CatchUp: 500,
		NextEvent: 4, NextSession: 3,
		Jump: sensortime.Jump{ID: 8, Size: gap, At: wall, FirstEvent: 4, FirstSession: 3},
	}
	if got := f.key(); got != wantKey {
		t.Errorf("key %+v, want %+v", got, wantKey)
	}
	if got := f.tables(); got != rows {
		t.Errorf("rows %q, want %q", got, rows)
	}
}

// T-U-30: the boot fields of the new key follow the reboot rule of a start. A
// stored floor above the rowids stays.
func TestTU30_ResetBootFields(t *testing.T) {
	for _, c := range []struct {
		name         string
		id           string
		boot         time.Duration
		mut          func(*sensortime.State)
		first, floor int64 // FirstEvent and NextEvent of the new key
		catchUp      int64
	}{
		{"same boot", resetBootA, 12 * time.Minute, nil, 1, 4, 500},
		{"other boot", resetBootB, 12 * time.Minute, nil, 4, 4, 0},
		{"boot clock below", resetBootA, 9 * time.Minute, nil, 4, 4, 0},
		{"no stored boot id", resetBootA, 12 * time.Minute, func(s *sensortime.State) { s.BootID = "" }, 4, 4, 0},
		{"stored floor above the rows", resetBootB, 12 * time.Minute, func(s *sensortime.State) { s.NextEvent = 50 }, 50, 50, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newResetFx(t, 2*resetHour, c.mut)
			f.id, f.boot = c.id, c.boot
			if code := f.run(2); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, f.err.String())
			}
			st := f.key()
			if st.FirstEvent != c.first || st.NextEvent != c.floor || st.CatchUp != c.catchUp || st.Jump.FirstEvent != c.floor {
				t.Errorf("key %+v; want first %d, floor %d, catch-up %d", st, c.first, c.floor, c.catchUp)
			}
			if st.BootID != c.id || st.BootClock != c.boot || st.GraceSum != 0 {
				t.Errorf("key %+v; want the boot id and clock of the source and U = 0", st)
			}
		})
	}
}

// T-U-30: the flag may differ from the gap by 1 hour, not by more.
func TestTU30_ResetFlagBound(t *testing.T) {
	for _, c := range []struct {
		gap  int64
		n    int
		runs bool
	}{
		{5 * resetHour, 4, true}, {5 * resetHour, 6, true}, {5 * resetHour, 5, true},
		{5*resetHour + 1, 4, false}, {5*resetHour - 1, 6, false},
		{5*resetHour + 1, 6, true}, {5*resetHour - 1, 4, true},
		{resetHour / 2, 0, true}, {5 * resetHour, -1, false},
	} {
		f := newResetFx(t, c.gap, nil)
		before := f.state()
		code := f.run(c.n)
		switch {
		case c.runs && code != 0:
			t.Errorf("gap %d, N %d: exit %d, stderr %q; want a reset", c.gap, c.n, code, f.err.String())
		case !c.runs:
			line := "phantom: clock reset: --forward-hours differs from the gap by more than 1 hour"
			if c.n < 0 {
				line = "phantom: clock reset: give --forward-hours N, the whole hours that the wall clock is ahead of the stored time"
			}
			f.refused(code, line, before)
		}
	}
}

// T-U-30: a start on the same host boot after a reset gives S = the wall clock
// of the reset plus the boot clock time since the reset.
func TestTU30_ResetThenStart(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	if code := f.run(2); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	root, err := os.OpenRoot(f.p.Root)
	mustOK(t, err)
	defer root.Close()
	q, err := event.NewQueue(8, event.NewCounters())
	mustOK(t, err)
	withState(t, f.p, "events.db", func(db *sql.DB) {
		w := store.NewWriter(db, q, false, slog.New(slog.DiscardHandler), store.Recovery{State: root, Origin: f.p.Origin})
		src := sensortime.Source{
			Wall:      func() time.Time { return resetWall.Add(-240 * time.Hour) },
			BootClock: func() (time.Duration, error) { return f.boot + 90*time.Second, nil },
			BootID:    func() (string, error) { return resetBootA, nil },
		}
		mustOK(t, w.StartClock(src))
	})
	if got, want := f.key().S, resetWall.UnixMilli()+90000; got != want {
		t.Errorf("S after the start %d, want %d", got, want)
	}
}

// T-U-30: a sensor that holds the store lock refuses the reset.
func TestTU30_ResetSensorRuns(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	root, err := os.OpenRoot(f.p.Root)
	mustOK(t, err)
	defer root.Close()
	held, err := lockStore(root)
	mustOK(t, err)
	defer held.Close()
	before := f.state()
	f.refused(f.run(2), "phantom: clock reset: a sensor runs on this state directory", before)
}

// T-U-30: another user gets the store owner error and no file. The test sets the
// effective user, so it needs no root.
func TestTU30_ResetOtherUser(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	mustOK(t, os.Remove(filepath.Join(f.p.Root, "store.lock")))
	resetEUID = func() int { return os.Geteuid() + 1 }
	before := f.state()
	f.refused(f.run(2), "store: state directory must be owned by the user that runs the sensor", before)
}

// T-U-30: as root, a state directory or a database file of another owner gives
// the store owner error. The refusal makes no store.lock, also when the user
// owns the directory. The test needs root, because only root can change an owner.
func TestTU30_ResetOtherOwnerRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the test must run as root to change an owner")
	}
	const other = 65534
	for _, c := range []struct{ name, target, line string }{
		{"state directory", "", "store: state directory must be owned by the user that runs the sensor"},
		{"database file", "events.db", "store: events.db must be owned by the user that runs the sensor"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newResetFx(t, 2*resetHour, nil)
			mustOK(t, os.Remove(filepath.Join(f.p.Root, "store.lock")))
			mustOK(t, os.Chown(filepath.Join(f.p.Root, c.target), other, other))
			before := listing(t, f.p.Root)
			if code := f.run(2); code != 1 || f.err.String() != c.line+"\n" {
				t.Errorf("exit %d, stderr %q; want exit 1 and %q", code, f.err.String(), c.line)
			}
			if after := listing(t, f.p.Root); after != before {
				t.Errorf("files changed:\nbefore %q\nafter  %q", before, after)
			}
		})
	}
}

// T-U-30: an absent database, a database with no key and a key that does not
// decode refuse and change nothing. The absent database makes no file. The
// store tests cover the older schema.
func TestTU30_ResetStoreRefusals(t *testing.T) {
	for _, c := range []struct{ name, sql, line string }{
		{"no key", "DELETE FROM meta WHERE key = 'sensor_time'", "store: sensor time has no stored value"},
		{"key does not decode", "UPDATE meta SET value = 'x' WHERE key = 'sensor_time'", "store: sensor time stored value is not valid"},
	} {
		f := newResetFx(t, 2*resetHour, nil)
		withState(t, f.p, "events.db", func(db *sql.DB) { mustExec(t, db, c.sql) })
		before := f.state()
		f.refused(f.run(2), c.line, before)
	}
	f := newResetFx(t, 2*resetHour, nil)
	p := testParams(t, "events.db")
	resetRoot = p.Root
	f.p = p
	if code := f.run(2); code != 1 || f.err.String() != "phantom: clock reset: the store database does not exist\n" {
		t.Errorf("exit %d, stderr %q", code, f.err.String())
	}
	if l := listing(t, p.Root); l != "" {
		t.Errorf("the refusal made files: %q", l)
	}
}

// T-U-30: each form of "clock" other than the reset form is a usage error.
func TestTU30_ResetUsage(t *testing.T) {
	const usage = "usage: phantom clock reset [--forward-hours N] <config-path>\n"
	rows := [][]string{
		{"clock"}, {"clock", "reset"}, {"clock", "other", "f.yaml"}, {"clock", "reset", "-x"}, {"clock", "reset", ""},
		{"clock", "reset", "a.yaml", "b.yaml"}, {"clock", "reset", "f.yaml", "--forward-hours", "1"},
		{"clock", "reset", "--forward-hours", "1"}, {"clock", "reset", "--forward-hours", "1", ""},
		{"clock", "reset", "--forward-hours", "1", "-x"}, {"clock", "reset", "--forward-hours=1", "f.yaml"},
		{"clock", "reset", "--forward-hours", "", "f.yaml"}, {"clock", "reset", "--forward-hours", "-1", "f.yaml"},
		{"clock", "reset", "--forward-hours", "+1", "f.yaml"}, {"clock", "reset", "--forward-hours", " 1", "f.yaml"},
		{"clock", "reset", "--forward-hours", "1.5", "f.yaml"}, {"clock", "reset", "--forward-hours", "12345678", "f.yaml"},
		{"clock", "reset", "--forward-hours", "2562048", "f.yaml"}, {"clock", "reset", "--forward-hours", "x", "f.yaml"},
	}
	for _, args := range rows {
		var so, se strings.Builder
		if code := run(args, nil, &so, &se); code != 2 || se.String() != usage || so.Len() != 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want exit 2 and the usage line", args, code, so.String(), se.String())
		}
	}
	for s, want := range map[string]int64{"0": 0, "0007": 7, "2562047": 2562047} {
		if n, ok := parseHours(s); !ok || n != want {
			t.Errorf("parseHours(%q) = %d, %v", s, n, ok)
		}
	}
}

// T-U-30: lockStore makes a file with the name store.lock in the state
// directory. The test spells the name, so a change of the constant fails it. The
// config loader and the store refuse the same name for store.path
// (validate_test.go, open_test.go).
func TestTU30_LockFileName(t *testing.T) {
	dir := t.TempDir()
	mustOK(t, os.Chmod(dir, 0o700))
	root, err := os.OpenRoot(dir)
	mustOK(t, err)
	defer root.Close()
	f, err := lockStore(root)
	mustOK(t, err)
	defer f.Close()
	fi, err := os.Lstat(filepath.Join(dir, "store.lock"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("store.lock: %v, %v", fi, err)
	}
}
