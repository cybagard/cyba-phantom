package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
)

// fsFake is the block and inode read of the pause tests. blocks is the used
// part of 1 000 blocks of a directory. inodes is the used part of 100 inodes.
// From the read number failFrom on, every read fails. 0 means never.
type fsFake struct {
	blocks, inodes map[*os.File]uint64
	failFrom       int
	reads          int
}

func (p *fsFake) read(f *os.File) (statfs, error) {
	p.reads++
	if p.failFrom > 0 && p.reads >= p.failFrom {
		return statfs{}, errors.New("statfs")
	}
	b, i := p.blocks[f], p.inodes[f]
	return statfs{blocks: 1000, bfree: 1000 - b, bavail: 1000 - b, files: 100, ffree: 100 - i, unit: 512}, nil
}

// pauseTrig is a schedule with a disk guard that reads fake file systems. The
// start is 12:00 UTC. The mark is 1 h before, so no scheduled run is due in
// the first 15 h. A test gives the cap. A high cap starts no cap run. The
// writer pauses when use is 0.9 or more. The run function records the time
// and the kind of each run: pause, cap or sched.
type pauseTrig struct {
	r    *rig
	s    *Schedule
	f    *fakeClock
	g    *DiskGuard
	fs   *fsFake
	use  float64
	runs []string
	log  bytes.Buffer
}

func newPauseTrig(t *testing.T, capBytes int64) *pauseTrig {
	t.Helper()
	return newPauseTrigAt(t, capBytes, "events.db")
}

// newPauseTrigAt puts the database at the name rel. It calls SetDiskGuard
// before SetMaxBytes, as the start of the process does.
func newPauseTrigAt(t *testing.T, capBytes int64, rel string) *pauseTrig {
	t.Helper()
	return newPauseTrigOrder(t, capBytes, rel, rel, false)
}

// newPauseTrigOrder opens the guard for guardRel and puts the database at rel.
// With capFirst, it calls SetMaxBytes before SetDiskGuard.
func newPauseTrigOrder(t *testing.T, capBytes int64, rel, guardRel string, capFirst bool) *pauseTrig {
	t.Helper()
	r := newRigAt(t, rel)
	check(t, r.root.Mkdir("tlog", 0o700))
	g, err := OpenDiskGuard(r.root, "tlog", guardRel)
	check(t, err)
	t.Cleanup(func() { g.Close() })
	p := &pauseTrig{r: r, g: g, fs: &fsFake{blocks: map[*os.File]uint64{}, inodes: map[*os.File]uint64{}}}
	g.fsRead = p.fs.read
	start := time.Date(2027, 2, 11, 12, 0, 0, 0, time.UTC)
	setMark(t, r.db, start.Add(-time.Hour))
	p.s, p.f = fakeSchedule(t, r, time.UTC, start, slog.New(slog.NewTextHandler(&p.log, nil)))
	if capFirst {
		check(t, p.s.SetMaxBytes(capBytes, rel))
	}
	r.w.SetDiskGuard(g)
	if !capFirst {
		check(t, p.s.SetMaxBytes(capBytes, rel))
	}
	// SetDiskGuard sets disk, so this goes after it.
	r.w.disk = func() (float64, error) { return p.use, nil }
	kind := ""
	p.s.tune = func(c *capRun) {
		if kind = "cap"; c.need != nil {
			kind = "pause"
		}
	}
	p.s.run = func(_ context.Context, steps []retentionStep) error {
		k := kind
		if len(steps) == fullSteps {
			k = "sched"
		}
		p.runs = append(p.runs, p.f.wall().Format("15:04")+" "+k)
		return nil
	}
	p.s.begin(context.Background())
	return p
}

// pause makes the writer paused or not. The pause starts at 95 % use.
func (p *pauseTrig) pause(on bool) {
	p.use = 0.5
	if on {
		p.use = 0.95
	}
	p.r.w.diskPaused()
}

// fsUse sets the block use of the file system of f, in tenths of a percent.
// It also sets the inode use, in percent.
func (p *pauseTrig) fsUse(f *os.File, tenths, inodes uint64) {
	p.fs.blocks[f], p.fs.inodes[f] = tenths, inodes
}

func (p *pauseTrig) want(t *testing.T, runs ...string) {
	t.Helper()
	if fmt.Sprint(p.runs) != fmt.Sprint(runs) {
		t.Fatalf("runs %v, want %v", p.runs, runs)
	}
}

// T-U-31: a pause below the cap starts one pause run at the next check. A
// check before the pause starts no run.
func TestTU31PauseStartsOnePauseRun(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.fsUse(p.g.dbFS(), 950, 0)
	minutes(p.s, p.f, 1)
	p.want(t)
	p.pause(true)
	minutes(p.s, p.f, 1)
	p.want(t, "12:02 pause")
}

// T-U-31: a pause that the run cannot end gives one fixed log line. It gives
// no second run in 60 checks. The line has no path and no value.
func TestTU31PauseThatStaysGetsOneRunAndOneLine(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	minutes(p.s, p.f, 60)
	p.want(t, "12:01 pause")
	line := "retention pause run did not end the pause"
	if got := strings.Count(p.log.String(), line); got != 1 || strings.Contains(p.log.String(), p.r.state) {
		t.Fatalf("%d lines about the pause that stays, want 1 with no state path", got)
	}
}

// T-U-31: each pause that stays gets its own line. Two pauses that stay give
// two runs and two lines.
func TestTU31EachPauseThatStaysGetsOneLine(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	minutes(p.s, p.f, 3)
	p.pause(false)
	minutes(p.s, p.f, 1)
	p.pause(true)
	minutes(p.s, p.f, 3)
	p.want(t, "12:01 pause", "12:05 pause")
	line := "retention pause run did not end the pause"
	if got := strings.Count(p.log.String(), line); got != 2 {
		t.Fatalf("%d lines about the pauses that stay, want 2", got)
	}
}

// T-U-31: the guard holds the directory of the database file. A pause run
// starts at the use of that directory, and not at the use of the state
// directory.
func TestTU31SetMaxBytesWiresTheDirectoryOfTheDatabaseFile(t *testing.T) {
	p := newPauseTrigAt(t, 1<<40, "sub/events.db")
	state, db := p.g.dirs[0], p.g.dbFS()
	sub, err := p.r.root.Stat("sub")
	check(t, err)
	dbi, err := db.Stat()
	check(t, err)
	if db == state || !os.SameFile(dbi, sub) {
		t.Fatal("the guard does not hold the directory sub")
	}
	p.pause(true)
	p.fsUse(db, 950, 0)
	p.fsUse(state, 500, 0)
	minutes(p.s, p.f, 1)
	p.want(t, "12:01 pause")

	q := newPauseTrigAt(t, 1<<40, "sub/events.db")
	q.pause(true)
	q.fsUse(q.g.dbFS(), 500, 0)
	q.fsUse(q.g.dirs[0], 990, 0)
	minutes(q.s, q.f, 5)
	q.want(t)
}

// T-U-31: a cap is set before the guard. Its name is in another directory than
// the guard opened. It starts no pause run. One fixed line shows it, with no
// state path. The counts stay zero. The state file system, which a pause run
// reads, is at 95 %.
func TestTU31CapBeforeTheGuardForAnotherDirectoryStartsNoPauseRun(t *testing.T) {
	p := newPauseTrigOrder(t, 1<<40, "sub/events.db", "events.db", true)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.fsUse(p.g.dirs[0], 950, 0)
	p.pause(true)
	minutes(p.s, p.f, 5)
	p.want(t)
	line := "retention pause run is off: cap name not in guard dir"
	if n := strings.Count(p.log.String(), line); n != 1 || strings.Contains(p.log.String(), p.r.state) {
		t.Fatalf("%d lines, log %q; want 1 with no state path", n, p.log.String())
	}
	if p.s.CapUnmet() != (CapUnmet{}) || p.s.EarlyEnds() != 0 || p.r.w.DiskCheckErrors() != 0 || retentionRows(t, p.r) != 0 {
		t.Fatalf("counts %+v, early ends %d, disk errors %d; want zero", p.s.CapUnmet(), p.s.EarlyEnds(), p.r.w.DiskCheckErrors())
	}
}

// T-U-31: a cap is set before the guard. Its name is in the directory of the
// guard. It still starts one pause run.
func TestTU31CapBeforeTheGuardForTheSameDirectoryStartsOnePauseRun(t *testing.T) {
	p := newPauseTrigOrder(t, 1<<40, "sub/events.db", "sub/events.db", true)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	minutes(p.s, p.f, 5)
	p.want(t, "12:01 pause")
	if strings.Contains(p.log.String(), "retention pause run is off") {
		t.Fatalf("the off line is in the log: %q", p.log.String())
	}
}

// T-U-31: the need of a pause run reads the file system of the database file.
// The database directory is at 95.0 % and the state directory at 50 %. The need
// is the bytes down to 84 %: (950 - 840) blocks of 512 bytes.
func TestTU31PauseRunNeedReadsTheDatabaseFileSystem(t *testing.T) {
	p := newPauseTrigAt(t, 1<<40, "sub/events.db")
	var need int64
	var needErr error
	tune := p.s.tune
	p.s.tune = func(c *capRun) {
		tune(c)
		if c.need != nil {
			need, needErr = c.need()
		}
	}
	p.fsUse(p.g.dbFS(), 950, 0)
	p.fsUse(p.g.dirs[0], 500, 0)
	p.pause(true)
	minutes(p.s, p.f, 1)
	p.want(t, "12:01 pause")
	if needErr != nil || need != 56320 {
		t.Fatalf("need %d, error %v; want 56320 and no error", need, needErr)
	}
}

// T-I-16: with a guard, SetMaxBytes refuses a name in another directory than
// the one that the guard opened. It sets no cap and changes no guard field. The
// error has no path.
func TestTI16_SetMaxBytesRefusesADirectoryThatTheGuardDidNotOpen(t *testing.T) {
	p := newPauseTrigAt(t, 1<<40, "sub/events.db")
	check(t, p.s.SetMaxBytes(0, ""))
	dir, name := p.g.dbDir, p.g.dbName
	for _, rel := range []string{"events.db", "other/events.db", "sub/deeper/events.db"} {
		if err := p.s.SetMaxBytes(5, rel); !errors.Is(err, errCapDir) || p.s.maxBytes != 0 {
			t.Fatalf("%s: error %v, cap %d; want the directory error and cap 0", rel, err, p.s.maxBytes)
		}
	}
	if p.g.dbDir != dir || p.g.dbName != name {
		t.Fatal("SetMaxBytes changed the guard")
	}
	if strings.Contains(errCapDir.Error(), p.r.state) {
		t.Fatal("the error has a path")
	}
}

// T-I-16: a guard with no directory of its own refuses a name that has one. It
// sets no cap.
func TestTI16_BareNameGuardRefusesADatabaseInADirectory(t *testing.T) {
	p := newPauseTrigOrder(t, 1<<40, "sub/events.db", "events.db", true)
	check(t, p.s.SetMaxBytes(0, ""))
	if err := p.s.SetMaxBytes(5, "sub/events.db"); !errors.Is(err, errCapDir) || p.s.maxBytes != 0 {
		t.Fatalf("error %v, cap %d; want the directory error and cap 0", err, p.s.maxBytes)
	}
}

// T-U-31: a new pause after a resume starts a new run. A resume and a new pause
// between two checks do the same. The check sees a paused writer both times.
// Only the count of pause starts shows the second pause.
func TestTU31NewPauseAfterAResumeStartsANewRun(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	minutes(p.s, p.f, 3)
	p.pause(false)
	minutes(p.s, p.f, 1)
	p.pause(true)
	minutes(p.s, p.f, 3)
	p.pause(false)
	p.pause(true) // no check between the resume and the new pause
	minutes(p.s, p.f, 3)
	p.want(t, "12:01 pause", "12:05 pause", "12:08 pause")
	if n := p.r.w.pauseStarts.Load(); n != 3 {
		t.Fatalf("%d pause starts, want 3", n)
	}
}

// T-U-31: a pause that does not come from the file system of the database file
// starts no run. This holds for a pause of the log directory and a pause from
// inodes. It holds also when the state directory is above the line and the
// database directory is below it. The line is 85 % of the blocks.
func TestTU31PauseOutsideTheDatabaseFileSystemStartsNoRun(t *testing.T) {
	p := newPauseTrigAt(t, 1<<40, "sub/events.db")
	state, db := p.g.dirs[0], p.g.dbFS()
	if db == state {
		t.Fatal("the database directory is the state directory")
	}
	p.pause(true)
	// The state and log directories and the inodes are above the line.
	p.fsUse(state, 990, 99)
	p.fsUse(p.g.dirs[1], 990, 99)
	p.fsUse(db, 500, 99)
	minutes(p.s, p.f, 20)
	p.want(t)
	p.fsUse(db, 849, 99)
	minutes(p.s, p.f, 1)
	p.want(t)
	p.fsUse(db, 850, 0)
	minutes(p.s, p.f, 1)
	p.want(t, "12:22 pause") // the first check at or above the line
	if n := p.r.w.DiskCheckErrors(); n != 0 {
		t.Fatalf("%d disk check errors, want 0", n)
	}
}

// T-U-31: with no cap, a pause starts no run.
func TestTU31PauseWithNoCapStartsNoRun(t *testing.T) {
	p := newPauseTrig(t, 0)
	p.fsUse(p.g.dbFS(), 990, 0)
	p.pause(true)
	minutes(p.s, p.f, 3)
	p.want(t)
}

// T-U-31: the pause run starts after a cap run that counted a reason. The lock
// of the cap runs holds, and it does not stop the pause run. The pause run
// does not clear the lock. It starts one time for the pause.
func TestTU31PauseRunStartsAfterAnUnmetCapRun(t *testing.T) {
	for _, reason := range []string{reasonKept, reasonSlow, reasonStuck, reasonFault} {
		p := newPauseTrig(t, 1)
		p.fsUse(p.g.dbFS(), 950, 0)
		p.pause(true)
		minutes(p.s, p.f, 1)
		p.s.lockFor(p.s.capGen.Load())(reason)
		minutes(p.s, p.f, 5)
		p.want(t, "12:01 cap", "12:02 pause")
		if !p.s.capLocked() {
			t.Fatalf("reason %s: no lock after the pause run", reason)
		}
	}
}

// T-U-31: in one check, a scheduled run comes first, then a cap run, then a
// pause run. Each check starts one run.
func TestTU31PauseRunComesAfterTheScheduledRunAndTheCapRun(t *testing.T) {
	p := newPauseTrig(t, 1)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	p.f.advance(15*time.Hour + 14*time.Minute) // 03:14 of the next day
	minutes(p.s, p.f, 1)                       // 03:15
	minutes(p.s, p.f, 1)
	p.s.lockFor(p.s.capGen.Load())(reasonKept)
	minutes(p.s, p.f, 1)
	p.want(t, "03:15 sched", "03:16 cap", "03:17 pause")
}

// T-U-31: a failed read of the block use in the trigger adds 1 to the disk
// check errors each time. It writes one fixed log line, with no path. It
// starts no run and adds no cap count.
func TestTU31FailedBlockReadInTheTriggerCountsAndLogsOnce(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.pause(true)
	p.fs.failFrom = 1
	minutes(p.s, p.f, 5)
	p.want(t)
	line := "retention cannot read the disk use of the database file"
	if n := p.r.w.DiskCheckErrors(); n != 5 || strings.Count(p.log.String(), line) != 1 || p.s.CapUnmet() != (CapUnmet{}) {
		t.Fatalf("%d disk check errors, log %q, counts %+v; want 5, one line and zero", n, p.log.String(), p.s.CapUnmet())
	}
	if strings.Contains(p.log.String(), p.r.state) {
		t.Fatalf("the log has the state path: %q", p.log.String())
	}
}

// T-U-31: a pause run with real steps. The writer is paused at 92 % use of the
// fake file system. The check starts one run. The run frees the need. The
// event of the run is dropped with a count, and the writer stays healthy. Then
// the pause ends and the writer writes again. The next check starts no run.
func TestTU31PauseRunEndsThePauseAndTheWriterWritesAgain(t *testing.T) {
	r, db, fake := pauseRig(t)
	check(t, r.root.Mkdir("tlog", 0o700))
	g, err := OpenDiskGuard(r.root, "tlog", "events.db")
	check(t, err)
	defer g.Close()
	g.fsRead = func(*os.File) (statfs, error) {
		b := fake.block()
		return statfs{blocks: b.used + b.avail, bfree: b.avail, bavail: b.avail, unit: 1}, nil
	}
	r.w.SetDiskGuard(g)
	use := 0.92 // the pause holds during the run: the event is dropped
	r.w.disk = func() (float64, error) { return use, nil }
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	var out bytes.Buffer
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, slog.New(slog.NewTextHandler(&out, nil)))
	s.limit = hangBound
	check(t, s.SetMaxBytes(db*11/10, "events.db"))
	runs, run := 0, serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error { runs++; return run(ctx, steps) }
	s.begin(context.Background())
	if !r.w.diskPaused() {
		t.Fatal("the writer is not paused at 92 %")
	}
	minutes(s, f, 1)
	if left := count(t, r.db, requests); runs != 1 || left >= 3000 || retentionRows(t, r) != 0 || r.w.Stats().Dropped != (Drops{Evidence: 1}) || !r.w.Healthy() {
		t.Fatalf("%d runs, %d rows left, %d retention rows, drops %+v, healthy %v", runs, left, retentionRows(t, r), r.w.Stats().Dropped, r.w.Healthy())
	}
	if n := r.w.DiskCheckErrors(); n != 0 || strings.Contains(out.String(), "retention cannot read the disk use") {
		t.Fatalf("%d disk check errors, log %q; want 0 and no fault line", n, out.String())
	}
	if fake.block().use() >= resumeAt {
		t.Fatalf("the use is %v after the run", fake.block().use())
	}
	use = fake.block().use()
	if r.w.diskPaused() {
		t.Fatal("the writer is paused after the run")
	}
	minutes(s, f, 3)
	before := r.rows()
	r.start()
	r.add(event.KindCallback, 10)
	r.commit()
	if after := r.rows(); runs != 1 || after != before+1 || r.w.Paused() {
		t.Fatalf("%d runs, %d rows after the write, %d before, paused %v; want 1, one more and no pause", runs, after, before, r.w.Paused())
	}
}

// T-U-31: a pause run counts no cap reason and sets no lock. The read of the
// block use for the need fails in the run. The run ends with no eviction. The
// failed read adds 1 to the disk check errors, with its own log line. The run
// adds no cap count and no cap log line.
func TestTU31PauseRunCountsNoCapReasonAndSetsNoLock(t *testing.T) {
	r, db, fake := pauseRig(t)
	check(t, r.root.Mkdir("tlog", 0o700))
	g, err := OpenDiskGuard(r.root, "tlog", "events.db")
	check(t, err)
	defer g.Close()
	reads := 0
	g.fsRead = func(*os.File) (statfs, error) {
		if reads++; reads > 1 { // the read of the trigger is the first
			return statfs{}, errors.New("statfs")
		}
		b := fake.block()
		return statfs{blocks: b.used + b.avail, bfree: b.avail, bavail: b.avail, unit: 1}, nil
	}
	r.w.SetDiskGuard(g)
	r.w.disk = func() (float64, error) { return 0.92, nil }
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	var out bytes.Buffer
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, slog.New(slog.NewTextHandler(&out, nil)))
	s.limit = hangBound
	check(t, s.SetMaxBytes(db*11/10, "events.db"))
	s.run = serveWithRun(r)
	s.begin(context.Background())
	r.w.diskPaused()
	minutes(s, f, 1) // a run with a fault starts again at the next check
	if left := count(t, r.db, requests); left != 3000 || s.CapUnmet() != (CapUnmet{}) || s.capLocked() {
		t.Fatalf("%d rows left, counts %+v, lock %v; want 3000, zero and no lock", left, s.CapUnmet(), s.capLocked())
	}
	if n := r.w.DiskCheckErrors(); n != 1 || strings.Contains(out.String(), "retention cap not applied") || strings.Count(out.String(), "retention cannot read the disk use") != 1 {
		t.Fatalf("%d disk check errors, log %q; want 1 and its own line only", n, out.String())
	}
}

// T-U-31: a need that is out of range is no disk fault. The read of the block
// use in the trigger works. In the run it gives a unit of 0, so the need gives
// errNeedRange. The run evicts nothing. It adds nothing to the disk check
// errors and writes no fault line. The run does not use up the pause, so the
// next check starts the run again.
func TestTU31PauseRunWithANeedOutOfRangeCountsNoFault(t *testing.T) {
	r, db, fake := pauseRig(t)
	check(t, r.root.Mkdir("tlog", 0o700))
	g, err := OpenDiskGuard(r.root, "tlog", "events.db")
	check(t, err)
	defer g.Close()
	reads := 0
	g.fsRead = func(*os.File) (statfs, error) {
		b := fake.block()
		unit := b.unit
		if reads++; reads > 1 { // the read of the trigger is the first
			unit = 0
		}
		return statfs{blocks: b.used + b.avail, bfree: b.avail, bavail: b.avail, unit: unit}, nil
	}
	r.w.SetDiskGuard(g)
	r.w.disk = func() (float64, error) { return 0.92, nil }
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	var out bytes.Buffer
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, slog.New(slog.NewTextHandler(&out, nil)))
	s.limit = hangBound
	check(t, s.SetMaxBytes(db*11/10, "events.db"))
	runs, run := 0, serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error { runs++; return run(ctx, steps) }
	s.begin(context.Background())
	r.w.diskPaused()
	minutes(s, f, 5)
	if runs != 5 {
		t.Fatalf("%d pause runs in 5 checks, want 5", runs)
	}
	if reads < 2 {
		t.Fatalf("%d reads, want the trigger read and the need read", reads)
	}
	if left := count(t, r.db, requests); left != 3000 {
		t.Fatalf("%d rows left, want 3000", left)
	}
	if n := r.w.DiskCheckErrors(); n != 0 || strings.Contains(out.String(), "retention cannot read the disk use") {
		t.Fatalf("%d disk check errors, log %q; want 0 and no fault line", n, out.String())
	}
}

// T-I-16: OpenDiskGuard holds a descriptor of the directory of the database
// file. A name with no directory part uses the state directory. A directory
// that does not exist is an error.
func TestTI16_OpenDiskGuardHoldsTheDirectoryOfTheDatabaseFile(t *testing.T) {
	r := newRigAt(t, "a/events.db")
	check(t, r.root.Mkdir("tlog", 0o700))
	g, err := OpenDiskGuard(r.root, "tlog", "events.db")
	check(t, err)
	defer g.Close()
	if g.dbDir != nil || g.dbFS() != g.dirs[0] {
		t.Fatal("a name with no directory part does not use the state directory")
	}
	h, err := OpenDiskGuard(r.root, "tlog", "a/events.db")
	check(t, err)
	defer h.Close()
	if h.dbDir == nil || h.dbFS() != h.dbDir {
		t.Fatal("no descriptor of the directory a")
	}
	if _, err := OpenDiskGuard(r.root, "tlog", "none/events.db"); err == nil {
		t.Fatal("a guard opened with no database directory")
	}
}

// T-U-31: Close closes the descriptor of the directory of the database file.
func TestTU31GuardCloseClosesTheDirectoryOfTheDatabaseFile(t *testing.T) {
	p := newPauseTrigAt(t, 1<<40, "sub/events.db")
	dir := p.g.dbDir
	if dir == nil {
		t.Fatal("no descriptor of the directory sub")
	}
	check(t, p.g.Close())
	if err := dir.Close(); err == nil {
		t.Fatal("the descriptor of the directory is still open after Close")
	}
}

// T-U-31: a pause run that ends with an error does not finish its pause. Each
// check starts a run again while the runs fail. Each failed run is an early
// end. One run that works finishes the pause. After it, the pause has no new
// run and one fixed log line.
func TestTU31PauseRunThatEndsWithAnErrorStartsAgain(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	fail, ran := true, p.s.run
	p.s.run = func(ctx context.Context, steps []retentionStep) error {
		err := ran(ctx, steps)
		if fail {
			return errors.New("run limit")
		}
		return err
	}
	minutes(p.s, p.f, 3)
	p.want(t, "12:01 pause", "12:02 pause", "12:03 pause")
	if n := p.s.EarlyEnds(); n != 3 {
		t.Fatalf("%d early ends, want 3", n)
	}
	fail = false
	minutes(p.s, p.f, 10)
	p.want(t, "12:01 pause", "12:02 pause", "12:03 pause", "12:04 pause")
	line := "retention pause run did not end the pause"
	if got := strings.Count(p.log.String(), line); got != 1 {
		t.Fatalf("%d lines about the pause that stays, want 1", got)
	}
}

// T-U-31: a pause run that counts the reason fault does not finish its pause.
// Only the second read of the database file system fails, one time: the read
// of the need. The next check starts a run again, and it evicts rows. The disk
// check errors stay at 1. The next checks start no run.
func TestTU31PauseRunWithAFaultStartsAgain(t *testing.T) {
	r, db, fake := pauseRig(t)
	check(t, r.root.Mkdir("tlog", 0o700))
	g, err := OpenDiskGuard(r.root, "tlog", "events.db")
	check(t, err)
	defer g.Close()
	reads := 0
	g.fsRead = func(*os.File) (statfs, error) {
		if reads++; reads == 2 { // the read of the trigger is the first
			return statfs{}, errors.New("statfs")
		}
		b := fake.block()
		return statfs{blocks: b.used + b.avail, bfree: b.avail, bavail: b.avail, unit: 1}, nil
	}
	r.w.SetDiskGuard(g)
	r.w.disk = func() (float64, error) { return 0.92, nil }
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(db*11/10, "events.db"))
	runs, run := 0, serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error { runs++; return run(ctx, steps) }
	s.begin(context.Background())
	r.w.diskPaused()
	minutes(s, f, 1)
	if left := count(t, r.db, requests); runs != 1 || left != 3000 {
		t.Fatalf("%d runs, %d rows left after the fault; want 1 and 3000", runs, left)
	}
	minutes(s, f, 3)
	if left := count(t, r.db, requests); runs != 2 || left >= 3000 {
		t.Fatalf("%d runs, %d rows left; want 2 and fewer than 3000", runs, left)
	}
	if n := r.w.DiskCheckErrors(); n != 1 || s.CapUnmet() != (CapUnmet{}) {
		t.Fatalf("%d disk check errors, counts %+v; want 1 and zero", n, s.CapUnmet())
	}
}

// T-U-31: a pause run that ends with no error and no fault finishes its pause.
// This holds when the run counts another reason, such as stuck. The next checks
// start no run.
func TestTU31PauseRunWithTheReasonStuckFinishesThePause(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	tune := p.s.tune
	p.s.tune = func(c *capRun) {
		tune(c)
		c.note(reasonStuck)
	}
	minutes(p.s, p.f, 5)
	p.want(t, "12:01 pause")
}

// T-U-31: a pause run starts at the resume line while the writer is paused. The
// use below 85 % gives no run. The use of 88 % with the writer still paused
// gives one run.
func TestTU31PauseRunStartsAtTheResumeLine(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	p.pause(true)
	p.fsUse(p.g.dbFS(), 849, 0)
	minutes(p.s, p.f, 5)
	p.want(t)
	p.fsUse(p.g.dbFS(), 880, 0)
	minutes(p.s, p.f, 5)
	p.want(t, "12:06 pause")
}
