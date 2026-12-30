package bundle

import (
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
)

// SetEventClock sets the clock for the ts of the bundle_load and
// bundle_rejected events. The sensor gives it the sensor time. A nil clock
// keeps the loader clock. The expires check, the swap gap and the token ring
// do not use it. Call it before the start load, so that the event of the
// start load also gets this clock. A later call is safe, because the call
// takes the load lock. The events before the call keep the old clock.
func (l *Loader) SetEventClock(c event.Clock) {
	loadMu.Lock()
	defer loadMu.Unlock()
	l.eventNow = c
}

// SetClock sets the clock and the sleep of the loader. A test uses it, so the
// swap gap needs no real wait. The sensor never calls it. A caller must call
// it before the first load. A call after the first load is not safe. The token
// ring reads the clock on request goroutines. The events read it when no event
// clock is set.
func (l *Loader) SetClock(now func() time.Time, sleep func(time.Duration)) {
	l.now, l.sleep = now, sleep
}
