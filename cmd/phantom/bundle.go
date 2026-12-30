package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cybagard/cyba-phantom/internal/bundle"
	bundlefetch "github.com/cybagard/cyba-phantom/internal/bundle/fetch"
	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/sensortime"
)

// releaseTrust returns the trust set of the release build. It holds public keys
// only and no test key (ADR-027). It is empty until the reference public key
// is known. Each call returns a new list.
func releaseTrust() bundle.TrustSet { return bundle.TrustSet{} }

// The seams of the bundle start. A test replaces them.
var (
	bundleTrust = releaseTrust
	newLoader   = bundle.NewLoader
	// ringBootClock is the boot clock of the token ring. A test replaces it.
	ringBootClock = sensortime.DefaultSource().BootClock
	// newFetchClient makes the client of the fetcher. A test replaces it to
	// see the logger that newFetcher gives.
	newFetchClient = bundlefetch.New
	// newFetcher makes the fetcher of the URL. It gives the run function
	// and the freeze input of the fetcher. For a URL that the client refuses,
	// it gives an error and no functions.
	newFetcher = func(url string, private []netip.Prefix, every time.Duration,
		l *bundle.Loader, lg *slog.Logger) (run func(context.Context), frozen func() bool, err error) {
		c, err := newFetchClient(url, private, lg)
		if err != nil {
			return nil, nil, err
		}
		f := bundlefetch.NewFetcher(c, l, every)
		return f.Run, f.Frozen, nil
	}
)

// bundlePart is the bundle part of the process. A nil loader means that no
// load ran.
type bundlePart struct {
	l  *bundle.Loader
	lg *slog.Logger
	// watch is the expiry watch. startFetchAndWatch sets it. The pointer is
	// nil with no watch.
	watch atomic.Pointer[bundle.ExpiryWatch]
}

// Reload asks the loader for one load with the source src. It is the one
// reload entry: SIGHUP calls it with SourceSignal. The loader reports the
// result (an event and a log line), and a rejected bundle leaves the running
// bundle. With no loader, Reload writes one fixed line, loads nothing and
// gives no event.
func (b *bundlePart) Reload(src bundle.Source) {
	if b.l == nil {
		b.lg.Error("bundle does not reload: no bundle loader")
		return
	}
	_, _ = b.l.LoadFrom(src)
}

// notifyReload returns the channel of the SIGHUP handler. The buffer of 1
// keeps one signal that comes during a load. signal.Notify drops the others.
func notifyReload() chan os.Signal {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	return hup
}

// reloadOnSignal calls Reload with SourceSignal for each signal on hup, one
// load at a time, until ctx ends. A load that has started runs to its end.
// A load in its wait for the swap gap has not started. When ctx ends, the
// stop of the loader ends that wait, and the load does not start. After ctx
// ended, no new load begins.
func (b *bundlePart) reloadOnSignal(ctx context.Context, hup <-chan os.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		}
		if ctx.Err() != nil {
			return
		}
		b.Reload(bundle.SourceSignal)
	}
}

// Healthy is true only when the start accepted a bundle and the state of
// the loader is not a fault.
func (b *bundlePart) Healthy() bool {
	return b.l != nil && b.l.Current() != nil && b.l.Healthy()
}

// startBundle loads the bundle one time with the source start. It runs only
// when the store part has a writer. Then the store opened and checked the
// state directory and its parents. Each failure writes one fixed line. No
// failure ends the process, and the decoys serve with no bundle (C3).
func startBundle(p startParams, s *storePart, q *event.Queue, lg *slog.Logger) *bundlePart {
	if s.writer == nil {
		lg.Error("bundle does not load: store is not running")
		return &bundlePart{lg: lg}
	}
	trust := bundleTrust()
	if trust.Check(nil) != nil {
		lg.Error("bundle does not load: trust set is not valid")
		return &bundlePart{lg: lg}
	}
	// A key error ends the load also for a reference bundle (fail closed).
	install, err := bundle.LoadOrCreateInstallKey(s.root)
	if err != nil {
		lg.Error("bundle does not load: install key is not valid")
		return &bundlePart{lg: lg}
	}
	l := newLoader(s.root, p.BundlePath, trust, install)
	l.SetEvents(q, lg)
	// The events of the loader carry S. With no S, they keep the loader clock.
	l.SetEventClock(s.EventClock())
	// The events of the loader carry S. With no S, they keep the loader clock.
	// The token window reads S, and the 25 h end of the replaced key set
	// reads the boot clock. With no S, the window keeps the loader clock.
	// The first Swap is in the start load, so this comes before it.
	l.Ring().SetClocks(s.EventClock(), ringBootClock)
	_, _ = l.Load(true) // the loader reports the result; Healthy shows it
	return &bundlePart{l: l, lg: lg}
}

// startFetchAndWatch starts the fetcher and the expiry watch in wg, both until
// ctx ends. It does nothing with no loader. With a loader, it first sets the
// stop of the loader to ctx.Done(). Then a load that is not a start load ends
// at the stop. The caller calls it before any such load. The fetcher starts
// only with a bundle.fetch_url. When newFetcher gives an error, the function
// writes one fixed line, and the sensor goes on with no fetcher (C3). The
// watch gets the freeze input of the fetcher, or nil with no fetcher. The
// watch has no hook: no alert sink exists yet.
func (b *bundlePart) startFetchAndWatch(ctx context.Context, wg *sync.WaitGroup, cfg *config.Config) {
	if b.l == nil {
		return
	}
	b.l.SetStop(ctx.Done())
	var frozen func() bool
	if u, ok := cfg.Get("bundle.fetch_url"); ok && u.Str != "" {
		every := cfg.Must("bundle.fetch_interval")
		run, fz, err := newFetcher(u.Str, cfg.PrivateList("bundle.fetch_private"), every.Dur, b.l, b.lg)
		if err != nil {
			b.lg.Error("bundle fetcher does not start")
		} else {
			frozen = fz
			wg.Go(func() { run(ctx) })
		}
	}
	w := bundle.NewExpiryWatch(b.l, frozen, nil, b.lg)
	b.watch.Store(w)
	wg.Go(func() { w.Run(ctx) })
}

// Degraded gives the reasons of the degraded state of the bundle. It is nil
// when no watch runs. It is safe for concurrent use.
func (b *bundlePart) Degraded() []string {
	if w := b.watch.Load(); w != nil {
		return w.Reasons()
	}
	return nil
}
