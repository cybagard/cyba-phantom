package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/sensortime"
	"github.com/cybagard/cyba-phantom/internal/store"
)

// The fixed lines of phantom clock reset. A line has no path, no file byte and
// no driver text. A refusal of the store has the fixed text of *store.Error.
const (
	resetUsage     = "usage: phantom clock reset [--forward-hours N] <config-path>"
	resetStateErr  = "phantom: clock reset: the state directory cannot be opened"
	resetNoDB      = "phantom: clock reset: the store database does not exist"
	resetRunsErr   = "phantom: clock reset: a sensor runs on this state directory"
	resetLockErr   = "phantom: clock reset: the store lock cannot be taken"
	resetSrcErr    = "phantom: clock reset: the boot clock or the boot id cannot be read"
	resetNoJump    = "phantom: clock reset: no forward jump is recorded"
	resetNotBehind = "phantom: clock reset: the start time is not before the wall clock;" +
		" the command changes nothing"
	resetNeedHours = "phantom: clock reset: give --forward-hours N, the whole hours that" +
		" the wall clock is ahead of the start time"
	resetBadHours = "phantom: clock reset: --forward-hours differs from the gap by more than 1 hour"
)

// maxResetS is the largest S in ms. maxResetHours is the largest N: that S in
// hours.
const (
	maxResetS     = 9223372036854
	maxResetHours = 2562047
)

// hourMS is one hour in ms. It is the bound of the flag.
const hourMS = int64(time.Hour / time.Millisecond)

// resetRoot is the state directory of the reset. Only tests change it.
var resetRoot = stateDir

// resetEUID gives the effective user id. Only tests change it.
var resetEUID = os.Geteuid

// resetSource gives the wall clock, the boot clock and the boot id. Only tests
// change it. The wall clock is a wall use: the command has no S. It compares
// the wall with the stored S and starts the new S from it.
var resetSource = sensortime.DefaultSource

// errRefused is the error of the step when it has already written its line.
var errRefused = errors.New("refused")

// clockCommand runs the clock commands. The caller gives the arguments after
// "clock". Each form other than "reset [--forward-hours N] <config-path>" is a
// usage error (exit 2). So is an N that is not 1 to 7 decimal digits, or is
// above maxResetHours. A valid N that is wrong for the gap is a refusal
// (exit 1).
func clockCommand(args, env []string, stdout, stderr io.Writer) int {
	hours := int64(-1) // -1: no flag
	if len(args) == 4 && args[0] == "reset" && args[1] == "--forward-hours" {
		n, ok := parseHours(args[2])
		if !ok {
			fmt.Fprintln(stderr, resetUsage)
			return 2
		}
		hours, args = n, append(args[:1:1], args[3])
	}
	if len(args) != 2 || args[0] != "reset" || args[1] == "" || strings.HasPrefix(args[1], "-") {
		fmt.Fprintln(stderr, resetUsage)
		return 2
	}
	return clockReset(resetRoot, args[1], hours, env, stdout, stderr)
}

// parseHours reads N: 1 to 7 decimal digits, no sign and no space.
func parseHours(s string) (int64, bool) {
	if s == "" || len(s) > 7 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n, n <= maxResetHours
}

// clockReset runs phantom clock reset for the state directory dir. hours is N,
// or -1 for no flag. It returns the exit code: 0, or 1 for each refusal.
func clockReset(dir, cfgPath string, hours int64, env []string, stdout, stderr io.Writer) int {
	paths, err := config.LoadPaths(cfgPath, env, netFor(true))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	rel := relState(paths.StorePath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		fmt.Fprintln(stderr, resetStateErr)
		return 1
	}
	defer root.Close()
	// The owner check comes before the lock and the open, so a refused user
	// makes no file. An absent database must not reach Open, which makes one.
	// The check does not find a delete of the database after the check.
	// The open then makes an empty database. Only the owner or root can do
	// that delete.
	exists, err := store.CheckOwner(root, rel, resetEUID())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !exists {
		fmt.Fprintln(stderr, resetNoDB)
		return 1
	}
	lock, err := lockStore(root)
	if err != nil {
		if errors.Is(err, errSensorRuns) {
			fmt.Fprintln(stderr, resetRunsErr)
		} else {
			fmt.Fprintln(stderr, resetLockErr)
		}
		return 1
	}
	defer lock.Close()
	// Reserved holds tlog.dir only. LoadPaths gives no acme.cache_dir and no
	// bundle.path. The config loader has already refused a store.path in one
	// of them. No Migrate runs: the reset changes no schema.
	db, err := store.Open(root, rel, store.Options{Reserved: []string{relState(paths.TLogDir)}})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	var moved int64
	err = store.ResetClock(context.Background(), db, func(v store.ClockView) (sensortime.State, error) {
		st, size, err := resetStep(v, hours, stdout, stderr)
		moved = size
		return st, err
	})
	if err != nil {
		if !errors.Is(err, errRefused) {
			fmt.Fprintln(stderr, err)
		}
		return 1
	}
	fmt.Fprintf(stdout, "phantom: clock reset: moved %d ms, kind reset\n", moved)
	return 0
}

// relState gives the absolute path p relative to the state directory, in slash
// form. Both paths are absolute, so Rel has no error here.
func relState(p string) string {
	r, _ := filepath.Rel(stateDir, p)
	return filepath.ToSlash(r)
}

// resetStep prints the stored time and chooses the case. It returns the new
// state and the size of the move, or errRefused after one fixed line.
func resetStep(v store.ClockView, hours int64, stdout, stderr io.Writer) (sensortime.State, int64, error) {
	src := resetSource()
	wall := src.Wall().UnixMilli()
	id, idErr := src.BootID()
	bc, bcErr := src.BootClock()
	if idErr != nil || bcErr != nil {
		fmt.Fprintln(stderr, resetSrcErr)
		return sensortime.State{}, 0, errRefused
	}
	st := v.State
	if j := st.Jump; j.ID == 0 {
		fmt.Fprintln(stdout, resetNoJump)
	} else {
		capped := 0
		if j.Capped {
			capped = 1
		}
		fmt.Fprintf(stdout, "phantom: clock reset: last forward jump: id %d, size %d ms, at %d ms,"+
			" event rows %d, session rows %d, capped %d\n", j.ID, j.Size, j.At, v.JumpEvents, v.JumpSessions, capped)
	}
	// On the same host boot, a start takes the stored S plus the boot clock
	// time since the stored value. The gap is the wall clock minus that start
	// S. In each other case, a start takes the stored S or the wall clock.
	sameBoot := st.BootID != "" && st.BootID == id && bc >= st.BootClock
	base := st.S
	if sameBoot {
		base = min(max(st.S+(bc-st.BootClock).Milliseconds(), 0), maxResetS)
	}
	gap := wall - base
	fmt.Fprintf(stdout, "phantom: clock reset: stored time %d ms, start time %d ms, wall clock %d ms,"+
		" wall clock minus start time %d ms (%d hours)\n", st.S, base, wall, gap, gap/hourMS)
	refuse := func(line string) (sensortime.State, int64, error) {
		fmt.Fprintln(stderr, line)
		return sensortime.State{}, 0, errRefused
	}
	switch {
	case gap <= 0:
		return refuse(resetNotBehind)
	case hours < 0:
		return refuse(resetNeedHours)
	case abs(hours*hourMS-gap) > hourMS:
		return refuse(resetBadHours)
	}
	floorEv, floorSes := max(st.NextEvent, v.MaxEvent+1), max(st.NextSession, v.MaxSession+1)
	n := st
	n.S, n.GraceSum, n.BootID, n.BootClock = wall, 0, id, bc
	n.NextEvent, n.NextSession = floorEv, floorSes
	// The next start on this boot takes the reset values and runs no reboot
	// rule. So the reset applies the reboot rule here.
	if !sameBoot {
		n.FirstEvent, n.FirstSession, n.CatchUp = floorEv, floorSes, 0
	}
	// The new jump id is above the highest id and above each clock_jump id.
	// It is the new highest id, and the new jump has no capped flag.
	id1 := 1 + max(st.Jump.ID, st.MaxJumpID, v.MaxJump)
	n.Jump = sensortime.Jump{
		ID: id1, Size: gap, At: wall,
		FirstEvent: floorEv, FirstSession: floorSes,
	}
	n.MaxJumpID = id1
	return n, gap, nil
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
