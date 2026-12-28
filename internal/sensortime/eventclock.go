package sensortime

import (
	"sync/atomic"
	"time"
)

// EventClock returns the function that gives the time of an event: S as a
// time. Many goroutines can call it. A call starts no goroutine. It never reads
// the wall clock.
//
// When Now returns an error, the function gives the last S that it gave. So the
// time of an event does not move back. The writer stops on the same error, so
// it stores no row with that time. If no S was ever read, it gives the unix
// epoch. That is not a wall time, and the writer stores no such event.
func (c *Clock) EventClock() func() time.Time {
	var last atomic.Int64
	if ms, err := c.Now(); err == nil {
		last.Store(ms)
	}
	return func() time.Time {
		ms, err := c.Now()
		if err != nil {
			return time.UnixMilli(last.Load())
		}
		for {
			old := last.Load()
			if ms <= old {
				return time.UnixMilli(old)
			}
			if last.CompareAndSwap(old, ms) {
				return time.UnixMilli(ms)
			}
		}
	}
}
