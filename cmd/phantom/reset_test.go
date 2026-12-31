package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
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
	idErr    error // the errors of the boot id and of the boot clock
	bcErr    error
	out, err strings.Builder
}

// newResetFx makes a state directory with a store.lock. The database has 3
// events, 2 sessions and a clock_jump row (id 7). The key has S = wall - gap,
// boot resetBootA at 10 min and last jump id 3. mut changes the key. The seams
// give the same boot at the same boot clock, so a start takes the stored S.
func newResetFx(t *testing.T, gap int64, mut func(*sensortime.State)) *resetFx {
	t.Helper()
	f := &resetFx{t: t, p: testParams(t, "events.db"), cfg: writeFile(t, validBody(t)), boot: 10 * time.Minute, id: resetBootA}
	st := sensortime.State{
		S: resetWall.UnixMilli() - gap, BootID: resetBootA, BootClock: 10 * time.Minute,
		FirstEvent: 1, FirstSession: 1, CatchUp: 500, NextEvent: 2, NextSession: 1,
		Jump:      sensortime.Jump{ID: 3, Size: 50, At: 100, FirstEvent: 2, FirstSession: 1},
		MaxJumpID: 3,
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
			BootClock: func() (time.Duration, error) { return f.boot, f.bcErr },
			BootID:    func() (string, error) { return f.id, f.idErr },
		}
	}
	return f
}

// startS runs a start on the same boot id. The boot clock is d after the
// seams, and the wall clock is far back. It gives the new S.
func (f *resetFx) startS(d time.Duration) int64 {
	f.t.Helper()
	root, err := os.OpenRoot(f.p.Root)
	mustOK(f.t, err)
	defer root.Close()
	q, err := event.NewQueue(8, event.NewCounters())
	mustOK(f.t, err)
	withState(f.t, f.p, "events.db", func(db *sql.DB) {
		w := store.NewWriter(db, q, false, slog.New(slog.DiscardHandler), store.Recovery{State: root, Origin: f.p.Origin})
		src := sensortime.Source{
			Wall:      func() time.Time { return resetWall.Add(-240 * time.Hour) },
			BootClock: func() (time.Duration, error) { return f.boot + d, nil },
			BootID:    func() (string, error) { return resetBootA, nil },
		}
		mustOK(f.t, w.StartClock(src))
	})
	return f.key().S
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

// undo runs "phantom clock reset --undo-jump id".
func (f *resetFx) undo(id int64) int {
	f.t.Helper()
	f.out.Reset()
	f.err.Reset()
	return run([]string{"clock", "reset", "--undo-jump", strconv.FormatInt(id, 10), f.cfg}, nil, &f.out, &f.err)
}

// state gives the file listing and each row of the database, the key too.
func (f *resetFx) state() (s string) {
	f.t.Helper()
	l := listing(f.t, f.p.Root) // before the open: a left -wal or -shm shows
	withState(f.t, f.p, "events.db", func(db *sql.DB) { s = dumpRows(f.t, db) })
	return l + s
}

// key gives the stored key.
func (f *resetFx) key() sensortime.State {
	f.t.Helper()
	st, err := sensortime.Decode(storedKey(f.t, f.p))
	mustOK(f.t, err)
	return st
}

// tables gives the event, session and clock_jump rows.
func (f *resetFx) tables() (s string) {
	f.t.Helper()
	for _, l := range strings.SplitAfter(f.state(), "\n") {
		if strings.HasPrefix(l, "event ") || strings.HasPrefix(l, "session ") || strings.HasPrefix(l, "clock_jump ") {
			s += l
		}
	}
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

// T-U-30: a start time equal to the wall clock refuses, with or without a
// flag. A start time after the wall clock needs --undo-jump (AC3): with no
// flag, or with --forward-hours, it refuses. Each refusal changes nothing.
// Three days with no recorded jump and no clock_jump row is one case. The
// command prints the jump line, or the line for no jump.
func TestTU30_ResetStartAfterWallNeedsUndo(t *testing.T) {
	for _, c := range []struct {
		gap    int64
		n      int
		noJump bool
		line   string
	}{
		{-72 * resetHour, -1, false, resetNeedUndo}, {-72 * resetHour, 0, false, resetNeedUndo},
		{-72 * resetHour, 72, false, resetNeedUndo}, {-1, 0, false, resetNeedUndo},
		{0, -1, false, resetNotBehind}, {0, 0, false, resetNotBehind}, {0, 72, false, resetNotBehind},
		{-72 * resetHour, 72, true, resetNeedUndo}, {0, 0, true, resetNotBehind},
	} {
		var mut func(*sensortime.State)
		if c.noJump {
			mut = func(s *sensortime.State) { s.Jump = sensortime.Jump{} }
		}
		f := newResetFx(t, c.gap, mut)
		if c.noJump {
			withState(t, f.p, "events.db", func(db *sql.DB) { mustExec(t, db, "DELETE FROM clock_jump") })
		}
		before := f.state()
		f.refused(f.run(c.n), c.line, before)
		if got := strings.Contains(f.out.String(), resetNoJump); got != c.noJump ||
			strings.Contains(f.out.String(), "last forward jump: id 3,") == c.noJump {
			t.Errorf("gap %d, no jump %v: stdout %q", c.gap, c.noJump, f.out.String())
		}
	}
}

// T-U-30: a reset moves S to the wall clock and changes no row time. The key
// has the new jump, U = 0 and the new boot fields. The command prints the last
// jump, the gap and the size of the move. A stored U above 0 is 0 after it.
func TestTU30_ResetForward(t *testing.T) {
	gap := 5*resetHour + resetHour/2
	f := newResetFx(t, gap, func(s *sensortime.State) { s.GraceSum = 1000 })
	rows := f.tables()
	wall := resetWall.UnixMilli()
	if code := f.run(5); code != 0 || f.err.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	want := "phantom: clock reset: last forward jump: id 3, size 50 ms, at 100 ms, event rows 2, session rows 2, capped 0\n" +
		fmt.Sprintf("phantom: clock reset: stored time %d ms, start time %d ms, wall clock %d ms,"+
			" wall clock minus start time %d ms (5 hours)\n", wall-gap, wall-gap, wall, gap) +
		fmt.Sprintf("phantom: clock reset: moved %d ms, kind reset\n", gap)
	if f.out.String() != want {
		t.Errorf("stdout %q, want %q", f.out.String(), want)
	}
	wantKey := sensortime.State{
		S: wall, BootID: resetBootA, BootClock: 10 * time.Minute, FirstEvent: 1, FirstSession: 1, CatchUp: 500,
		NextEvent: 4, NextSession: 3,
		Jump:      sensortime.Jump{ID: 8, Size: gap, At: wall, FirstEvent: 4, FirstSession: 3},
		MaxJumpID: 8,
	}
	if got := f.key(); got != wantKey {
		t.Errorf("key %+v, want %+v", got, wantKey)
	}
	if got := f.tables(); got != rows {
		t.Errorf("rows %q, want %q", got, rows)
	}
}

// T-U-30: the printout of the last forward jump shows the capped flag. The new
// jump of the reset has no flag.
func TestTU30_ResetShowsCappedFlag(t *testing.T) {
	f := newResetFx(t, 2*resetHour, func(s *sensortime.State) { s.Jump.Capped = true })
	if code := f.run(2); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	if want := "event rows 2, session rows 2, capped 1\n"; !strings.Contains(f.out.String(), want) {
		t.Errorf("stdout %q, want a line with %q", f.out.String(), want)
	}
	if st := f.key(); st.Jump.Capped || st.Jump.ID != 8 || st.MaxJumpID != 8 {
		t.Errorf("key %+v; want jump 8 with no flag", st)
	}
}

// T-U-30: the boot fields of the new key follow the reboot rule of a start. A
// stored floors above the rowids stay. The new jump id is 1 more than the
// larger of the stored id and the largest clock_jump id.
func TestTU30_ResetBootFields(t *testing.T) {
	floors := func(s *sensortime.State) { s.NextEvent, s.NextSession = 50, 40 }
	for _, c := range []struct {
		name         string
		id           string
		boot         time.Duration
		mut          func(*sensortime.State)
		first, floor int64 // FirstEvent and NextEvent of the new key
		catchUp, ses int64 // CatchUp, and NextSession and Jump.FirstSession
		jumpID       int64
	}{
		{"same boot", resetBootA, 12 * time.Minute, nil, 1, 4, 500, 3, 8},
		{"equal boot clock", resetBootA, 10 * time.Minute, nil, 1, 4, 500, 3, 8},
		{"other boot", resetBootB, 12 * time.Minute, nil, 4, 4, 0, 3, 8},
		{"boot clock below", resetBootA, 9 * time.Minute, nil, 4, 4, 0, 3, 8},
		{"no stored boot id", resetBootA, 12 * time.Minute, func(s *sensortime.State) { s.BootID = "" }, 4, 4, 0, 3, 8},
		{"stored floors above the rows", resetBootB, 12 * time.Minute, floors, 50, 50, 0, 40, 8},
		{"stored jump id above the rows", resetBootA, 12 * time.Minute,
			func(s *sensortime.State) { s.Jump.ID, s.MaxJumpID = 20, 20 }, 1, 4, 500, 3, 21},
		// The id is above the highest id. This holds when the last jump has
		// a lower id. It holds when a reset left no jump.
		{"highest id above the rows", resetBootA, 12 * time.Minute,
			func(s *sensortime.State) { s.MaxJumpID = 30 }, 1, 4, 500, 3, 31},
		{"highest id equal to the rows", resetBootA, 12 * time.Minute,
			func(s *sensortime.State) { s.MaxJumpID = 7 }, 1, 4, 500, 3, 8},
		{"highest id with no jump", resetBootA, 12 * time.Minute,
			func(s *sensortime.State) { s.Jump, s.MaxJumpID = sensortime.Jump{}, 15 }, 1, 4, 500, 3, 16},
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
			if st.NextSession != c.ses || st.Jump.FirstSession != c.ses || st.Jump.ID != c.jumpID ||
				st.MaxJumpID != c.jumpID || st.Jump.Capped {
				t.Errorf("key %+v; want session floor %d, jump id %d, highest id %d and no capped flag",
					st, c.ses, c.jumpID, c.jumpID)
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
			line := resetBadHours
			if c.n < 0 {
				line = resetNeedHours
			}
			f.refused(code, line, before)
		}
	}
}

// T-U-30: a start on the same host boot after a reset gives S. It is the wall
// clock of the reset plus the boot clock time since then.
func TestTU30_ResetThenStart(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	if code := f.run(2); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	if got, want := f.startS(90*time.Second), resetWall.UnixMilli()+90000; got != want {
		t.Errorf("S after the start %d, want %d", got, want)
	}
}

// T-U-30: on the same host boot, the gap is the wall clock minus the S of a
// start now. That S is the stored S plus the boot clock time since then. If it
// is after the wall clock, a reset with no --undo-jump refuses and changes
// nothing. Else the move and the jump size are the gap. A start after the
// reset is not below the S of a start with no reset.
func TestTU30_ResetSameBoot(t *testing.T) {
	f := newResetFx(t, 72*resetHour, nil)
	f.boot = 10*time.Minute + 240*time.Hour
	before := f.state()
	f.refused(f.run(72), resetNeedUndo, before)

	f = newResetFx(t, 10*resetHour, nil)
	f.boot = 10*time.Minute + 4*time.Hour
	before = f.state()
	f.refused(f.run(10), resetBadHours, before)
	if code := f.run(6); code != 0 || f.err.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	wall := resetWall.UnixMilli()
	want := fmt.Sprintf("phantom: clock reset: moved %d ms, kind reset\n", 6*resetHour)
	if j := f.key().Jump; j.Size != 6*resetHour || !strings.HasSuffix(f.out.String(), want) {
		t.Errorf("jump %+v, stdout %q; want size and move %d", j, f.out.String(), 6*resetHour)
	}
	noReset := wall - 10*resetHour + 4*resetHour + 90000
	if got := f.startS(90 * time.Second); got != wall+90000 || got < noReset {
		t.Errorf("S after the start %d, want %d, and not below %d", got, wall+90000, noReset)
	}
}

// jumpOf sets the last jump of the key to size j and the capped flag. The time
// of the jump is its size, so the key stays valid. Its ids stay.
func jumpOf(j int64, capped bool) func(*sensortime.State) {
	return func(s *sensortime.State) { s.Jump.Size, s.Jump.At, s.Jump.Capped = j, j, capped }
}

// T-U-30 (AC1, AC2): reset (a) moves S back to the wall clock by d. It adds a
// row with j = -d over the rows of the jump, and clears the jump record. The
// highest id is the id of the row. On another host boot the key has the boot
// fields of the reboot rule. The rows of event and session stay. The size of
// the move is -d. A jump of size d or more gives exit 0 and the reset row.
func TestTU30_ResetUndoJump(t *testing.T) {
	const d = 40 * 24 * resetHour
	wall := resetWall.UnixMilli()
	for _, c := range []struct {
		name           string
		id             string
		j              int64
		first, catchUp int64
	}{
		{"same boot", resetBootA, d, 1, 500},
		{"other boot", resetBootB, d, 4, 0},
		{"jump larger than d", resetBootA, d + 1, 1, 500},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The stored GraceSum is 1000. The key after the reset has 0.
			f := newResetFx(t, -d, func(s *sensortime.State) {
				jumpOf(c.j, false)(s)
				s.GraceSum = 1000
			})
			f.id = c.id
			rows := f.tables()
			if code := f.undo(3); code != 0 || f.err.Len() != 0 {
				t.Fatalf("exit %d, stderr %q", code, f.err.String())
			}
			if want := fmt.Sprintf("phantom: clock reset: moved %d ms, kind reset\n", -d); !strings.HasSuffix(f.out.String(), want) {
				t.Errorf("stdout %q; want the last line %q", f.out.String(), want)
			}
			wantKey := sensortime.State{
				S: wall, BootID: c.id, BootClock: 10 * time.Minute, FirstEvent: c.first, FirstSession: 1, CatchUp: c.catchUp,
				NextEvent: 4, NextSession: 3, MaxJumpID: 8,
			}
			if c.first == 4 {
				wantKey.FirstSession = 3
			}
			if got := f.key(); got != wantKey {
				t.Errorf("key %+v, want %+v", got, wantKey)
			}
			old := "clock_jump [7 1 2 1 1 5 5]\n"
			want := strings.Replace(rows, old, old+fmt.Sprintf("clock_jump [8 2 3 1 2 %d %d]\n", -d, int64(math.MaxInt64)), 1)
			if after := f.tables(); after != want {
				t.Errorf("rows %q; want the old rows and the reset row: %q", after, want)
			}
		})
	}
}

// T-U-30 (AC7): on the same host boot, after a stop of 10 days, d comes from
// the start S. It does not come from the stored S. The row and the move are -d.
// A jump of size d gives exit 0, the row and the move. A jump of size d - 1
// refuses. It also refuses when the size is above the stored S minus the
// wall clock, but below d.
func TestTU30_ResetUndoJumpAfterStop(t *testing.T) {
	d := 10*24*resetHour - 2*resetHour
	f := newResetFx(t, 2*resetHour, jumpOf(d-1, false))
	f.boot = 10*time.Minute + 240*time.Hour
	before := f.state()
	f.refused(f.undo(3), resetSmall, before)
	f = newResetFx(t, 2*resetHour, jumpOf(d, false))
	f.boot = 10*time.Minute + 240*time.Hour
	if code := f.undo(3); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	want := fmt.Sprintf("clock_jump [8 2 3 1 2 %d %d]\n", -d, int64(math.MaxInt64))
	if !strings.Contains(f.tables(), want) || !strings.HasSuffix(f.out.String(), fmt.Sprintf("moved %d ms, kind reset\n", -d)) {
		t.Errorf("rows %q, stdout %q; want j and move %d", f.tables(), f.out.String(), -d)
	}
	// The stored S is 2 hours after the wall clock. The start S is 242 hours
	// after it. A jump of 5 hours is above the stored S minus the wall clock,
	// but below d. It refuses. A jump of size d is accepted.
	d = 242 * resetHour
	for _, size := range []int64{5 * resetHour, d - 1} {
		f = newResetFx(t, -2*resetHour, jumpOf(size, false))
		f.boot = 10*time.Minute + 240*time.Hour
		before = f.state()
		f.refused(f.undo(3), resetSmall, before)
	}
	f = newResetFx(t, -2*resetHour, jumpOf(d, false))
	f.boot = 10*time.Minute + 240*time.Hour
	if code := f.undo(3); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, f.err.String())
	}
	want = fmt.Sprintf("clock_jump [8 2 3 1 2 %d %d]\n", -d, int64(math.MaxInt64))
	if !strings.Contains(f.tables(), want) || !strings.HasSuffix(f.out.String(), fmt.Sprintf("moved %d ms, kind reset\n", -d)) {
		t.Errorf("rows %q, stdout %q; want j and move %d", f.tables(), f.out.String(), -d)
	}
}

// T-U-30 (AC3, AC5): reset (a) refuses and changes nothing. The cases: a wrong
// id, no jump, a capped jump, and a jump smaller than d. The refusals come in
// a fixed order. The nearest accepted case of each follows it.
func TestTU30_ResetUndoJumpRefusals(t *testing.T) {
	const d = 5 * resetHour
	noJump := func(s *sensortime.State) { s.Jump = sensortime.Jump{} }
	for _, c := range []struct {
		name string
		mut  func(*sensortime.State)
		id   int64
		line string // "" when the reset runs
	}{
		{"jump id", jumpOf(d, false), 3, ""},
		{"id above the jump id", jumpOf(d, false), 4, resetNotLast},
		{"id below the jump id", jumpOf(d, false), 2, resetNotLast},
		{"id of the largest row id", jumpOf(d, false), 7, resetNotLast},
		{"no jump", noJump, 3, resetNotLast},
		{"no jump, id of the highest id", func(s *sensortime.State) { noJump(s); s.MaxJumpID = 9 }, 9, resetNotLast},
		{"capped jump", jumpOf(d, true), 3, resetCapped},
		{"capped jump, wrong id", jumpOf(d, true), 4, resetNotLast},
		{"capped jump smaller than d", jumpOf(d-1, true), 3, resetCapped},
		{"jump of size d - 1", jumpOf(d-1, false), 3, resetSmall},
		{"jump of size 1", jumpOf(1, false), 3, resetSmall},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newResetFx(t, -d, c.mut)
			before := f.state()
			code := f.undo(c.id)
			if c.line == "" {
				if code != 0 {
					t.Fatalf("exit %d, stderr %q", code, f.err.String())
				}
				return
			}
			f.refused(code, c.line, before)
		})
	}
	// The flag on a start time before the wall clock or at it.
	f := newResetFx(t, d, nil)
	before := f.state()
	f.refused(f.undo(3), resetNeedHours, before)
	f = newResetFx(t, 0, nil)
	before = f.state()
	f.refused(f.undo(3), resetNotBehind, before)
}

// T-U-30 (AC8): with 4096 clock_jump rows, reset (a) adds its row. The row and
// the key are one transaction at synchronous=FULL: a failed FULL pragma gives
// exit 1 and no row.
func TestTU30_ResetUndoJumpAtTheCap(t *testing.T) {
	const d = 5 * resetHour
	fill := func(f *resetFx) {
		withState(t, f.p, "events.db", func(db *sql.DB) {
			mustExec(t, db, "WITH RECURSIVE c(n) AS (SELECT 100 UNION ALL SELECT n+1 FROM c WHERE n < 4194) "+
				"INSERT INTO clock_jump SELECT n, 5, 4, 5, 4, 1, 1 FROM c")
		})
	}
	count := func(f *resetFx) (n int) {
		withState(t, f.p, "events.db", func(db *sql.DB) {
			mustOK(t, db.QueryRow("SELECT count(*) FROM clock_jump").Scan(&n))
		})
		return n
	}
	f := newResetFx(t, -d, jumpOf(d, false))
	fill(f)
	if n := count(f); n != 4096 {
		t.Fatalf("%d clock_jump rows before the reset, want 4096", n)
	}
	before := f.state()
	old := store.SetResetPragmaHook(func(stmt string) error {
		if stmt == "PRAGMA synchronous=FULL" {
			return errors.New("refused")
		}
		return nil
	})
	f.refused(f.undo(3), "store: writer database write failed", before)
	store.SetResetPragmaHook(old)
	if code := f.undo(3); code != 0 || count(f) != 4097 || f.key().MaxJumpID != 4195 {
		t.Fatalf("exit %d, stderr %q, %d rows, key %+v; want 4097 rows and highest id 4195", code, f.err.String(), count(f), f.key())
	}
}

// T-U-30: a boot id error alone refuses. So does a boot clock error alone.
// Each gives the source line and changes nothing.
func TestTU30_ResetSourceErrors(t *testing.T) {
	boom := errors.New("source error")
	for _, c := range [][2]error{{boom, nil}, {nil, boom}} {
		f := newResetFx(t, 2*resetHour, nil)
		f.idErr, f.bcErr = c[0], c[1]
		before := f.state()
		f.refused(f.run(2), resetSrcErr, before)
	}
}

// T-U-30: a failed FULL pragma gives exit 1 and changes nothing.
func TestTU30_ResetFullPragmaFails(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	old := store.SetResetPragmaHook(func(stmt string) error {
		if stmt == "PRAGMA synchronous=FULL" {
			return errors.New("refused")
		}
		return nil
	})
	t.Cleanup(func() { store.SetResetPragmaHook(old) })
	before := f.state()
	f.refused(f.run(2), "store: writer database write failed", before)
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

// T-U-30: a holder keeps the lock when someone deletes store.lock and makes a
// new file with the same name. No link and no other handle of the old file
// stays. The reset refuses with exit code 1 and changes nothing.
func TestTU30_ResetNewLockFile(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	root, err := os.OpenRoot(f.p.Root)
	mustOK(t, err)
	defer root.Close()
	held, err := lockStore(root)
	mustOK(t, err)
	defer held.Close()
	name := filepath.Join(f.p.Root, "store.lock")
	mustOK(t, os.Remove(name))
	mustOK(t, os.WriteFile(name, nil, 0o600))
	before := f.state()
	f.refused(f.run(2), "phantom: clock reset: a sensor runs on this state directory", before)
}

// T-U-30: another user gets the store owner error and no file. The test sets
// the effective user, so it needs no root.
func TestTU30_ResetOtherUser(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	mustOK(t, os.Remove(filepath.Join(f.p.Root, "store.lock")))
	resetEUID = func() int { return os.Geteuid() + 1 }
	before := f.state()
	f.refused(f.run(2), "store: state directory must be owned by the user that runs the sensor", before)
}

// T-U-30: as root, a state directory or a database file of another owner gives
// the store owner error. The refusal makes no store.lock, also when the user
// owns the directory. Only root can change an owner, so the test needs root.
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

// T-U-30: a database with no key refuses and changes nothing. An absent
// database refuses and makes no file. The store tests cover the other stored
// values.
func TestTU30_ResetStoreRefusals(t *testing.T) {
	f := newResetFx(t, 2*resetHour, nil)
	withState(t, f.p, "events.db", func(db *sql.DB) { mustExec(t, db, "DELETE FROM meta WHERE key = 'sensor_time'") })
	before := f.state()
	f.refused(f.run(2), "store: sensor time has no stored value", before)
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
	const usage = "usage: phantom clock reset [--forward-hours N | --undo-jump ID] <config-path>\n"
	rows := [][]string{
		{"clock"}, {"clock", "reset"}, {"clock", "other", "f.yaml"}, {"clock", "reset", "-x"}, {"clock", "reset", ""},
		{"clock", "reset", "a.yaml", "b.yaml"}, {"clock", "reset", "f.yaml", "--forward-hours", "1"},
		{"clock", "reset", "--forward-hours", "1"}, {"clock", "reset", "--forward-hours", "1", ""},
		{"clock", "reset", "--forward-hours", "1", "-x"}, {"clock", "reset", "--forward-hours=1", "f.yaml"},
	}
	for _, n := range []string{"", "-1", "+1", " 1", "1.5", "x", "12345678", "2562048"} {
		rows = append(rows, []string{"clock", "reset", "--forward-hours", n, "f.yaml"})
	}
	// Both flags, a flag twice, a flag with no value or no path. Also an ID
	// that is not 1 to 19 digits, is 0, or is above the largest int64.
	rows = append(rows,
		[]string{"clock", "reset", "--forward-hours", "1", "--undo-jump", "2", "f.yaml"},
		[]string{"clock", "reset", "--undo-jump", "2", "--forward-hours", "1", "f.yaml"},
		[]string{"clock", "reset", "--undo-jump", "2", "--undo-jump", "2", "f.yaml"},
		[]string{"clock", "reset", "--forward-hours", "1", "--forward-hours", "1", "f.yaml"},
		[]string{"clock", "reset", "--undo-jump", "2"}, []string{"clock", "reset", "--undo-jump", "2", ""},
		[]string{"clock", "reset", "--undo-jump", "2", "-x"}, []string{"clock", "reset", "--undo-jump=2", "f.yaml"},
		[]string{"clock", "reset", "f.yaml", "--undo-jump", "2"})
	for _, n := range []string{"", "0", "00", "-1", "+1", " 1", "1.5", "x", "9223372036854775808", "10000000000000000000"} {
		rows = append(rows, []string{"clock", "reset", "--undo-jump", n, "f.yaml"})
	}
	for _, args := range rows {
		var so, se strings.Builder
		if code := run(args, nil, &so, &se); code != 2 || se.String() != usage || so.Len() != 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want exit 2 and the usage line", args, code, so.String(), se.String())
		}
	}
	for s, want := range map[string]int64{"0": 0, "9": 9, "19": 19, "0007": 7, "2562047": 2562047} {
		if n, ok := parseHours(s); !ok || n != want {
			t.Errorf("parseHours(%q) = %d, %v", s, n, ok)
		}
	}
	for s, want := range map[string]int64{"1": 1, "0007": 7, "9223372036854775807": math.MaxInt64} {
		if n, ok := parseJumpID(s); !ok || n != want {
			t.Errorf("parseJumpID(%q) = %d, %v", s, n, ok)
		}
	}
}

// T-U-30: lockStore makes a file with the name store.lock in the state
// directory. The test spells the name, so a change of the constant fails it.
// The config loader and the store refuse the same name for store.path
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
