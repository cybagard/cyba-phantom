package sensortime

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// evSrc is a source with a wall clock 2 d after S at boot clock 0.
func evSrc(boot *atomic.Int64, fail *atomic.Bool) (Source, int64) {
	s0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	return Source{
		Wall: func() time.Time { return time.UnixMilli(s0 + 2*24*3600*1000) },
		BootClock: func() (time.Duration, error) {
			if fail.Load() {
				return 0, errors.New("boot clock")
			}
			return time.Duration(boot.Load()), nil
		},
		BootID: func() (string, error) { return "11111111-1111-4111-8111-111111111111", nil },
	}, s0 + 2*24*3600*1000
}

// T-U-30: the event clock gives S, and S follows the boot clock. The wall
// clock of the source only sets the start.
func TestTU30EventClockGivesS(t *testing.T) {
	var boot atomic.Int64
	var fail atomic.Bool
	src, s := evSrc(&boot, &fail)
	clk, _, err := Start(src, StartInput{NextEvent: 1, NextSession: 1})
	if err != nil {
		t.Fatal(err)
	}
	now := clk.EventClock()
	if got := now().UnixMilli(); got != s {
		t.Fatalf("event time %d, want S %d", got, s)
	}
	boot.Store(int64(time.Minute))
	if got := now().UnixMilli(); got != s+time.Minute.Milliseconds() {
		t.Fatalf("event time %d after 1 min, want %d", got, s+time.Minute.Milliseconds())
	}
}

// T-U-30: after a boot clock error, the event clock gives the last S that it
// gave. It does not give the wall clock, and the time does not move back. It
// gives S again when the error ends.
func TestTU30EventClockKeepsTheLastSOnAnError(t *testing.T) {
	var boot atomic.Int64
	var fail atomic.Bool
	src, s := evSrc(&boot, &fail)
	clk, _, err := Start(src, StartInput{NextEvent: 1, NextSession: 1})
	if err != nil {
		t.Fatal(err)
	}
	now := clk.EventClock()
	boot.Store(int64(time.Minute))
	last := s + time.Minute.Milliseconds()
	if got := now().UnixMilli(); got != last {
		t.Fatalf("event time %d, want %d", got, last)
	}
	fail.Store(true)
	for range 3 {
		if got := now().UnixMilli(); got != last {
			t.Fatalf("event time %d in the error, want the last S %d", got, last)
		}
	}
	fail.Store(false)
	boot.Store(int64(2 * time.Minute))
	if got := now().UnixMilli(); got != s+2*time.Minute.Milliseconds() {
		t.Fatalf("event time %d after the error, want %d", got, s+2*time.Minute.Milliseconds())
	}
}

// T-U-30: a clock that starts with an error gives the epoch, not the wall.
func TestTU30EventClockWithNoSGivesTheEpoch(t *testing.T) {
	var boot atomic.Int64
	var fail atomic.Bool
	src, _ := evSrc(&boot, &fail)
	clk, _, err := Start(src, StartInput{NextEvent: 1, NextSession: 1})
	if err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if got := clk.EventClock()().UnixMilli(); got != 0 {
		t.Fatalf("event time %d with no S, want 0", got)
	}
}

// T-U-30: many goroutines read the event clock. Under the race detector this
// checks the shared state, and no value is below the first S.
func TestTU30EventClockManyGoroutines(t *testing.T) {
	var boot atomic.Int64
	var fail atomic.Bool
	src, s := evSrc(&boot, &fail)
	clk, _, err := Start(src, StartInput{NextEvent: 1, NextSession: 1})
	if err != nil {
		t.Fatal(err)
	}
	now := clk.EventClock()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 200 {
				boot.Store(int64(g*200+i) * int64(time.Millisecond))
				if now().UnixMilli() < s {
					t.Error("event time below the first S")
					return
				}
			}
		})
	}
	wg.Wait()
}
