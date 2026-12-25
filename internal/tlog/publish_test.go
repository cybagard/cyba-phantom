package tlog

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/egress/egresstest"
	"golang.org/x/mod/sumdb/note"
)

const (
	tokenMarker = "tok-MARKER-7f3a91"
	tokenVar    = "TLOG_TEST_PUBLISH_TOKEN"
	respText    = "RESPONSE-TEXT-do-not-log"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// fakeTarget is an HTTPS target on an ephemeral port. It records the size in the
// body of each request and the Authorization header.
type fakeTarget struct {
	*httptest.Server
	mu       sync.Mutex
	status   int    // 0: 200
	queue    []int  // the status of the next requests, before status; 0: 200
	open     int    // connections that are not closed
	conns    int    // connections that the server accepted
	location string // sent with a 3xx status
	big      bool   // a response body of 1 MiB
	stall    chan struct{}
	arrived  chan struct{} // gets a signal for a request that arrives, if not nil and not full
	alias    string        // the URL that the spool uses, if it is not the server URL
	attempts []uint64
	stored   []uint64
	auth     []string
}

func newTarget(t *testing.T) *fakeTarget {
	t.Helper()
	f := &fakeTarget{}
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		lines := strings.Split(string(body), "\n")
		size, _ := strconv.ParseUint(lines[min(1, len(lines)-1)], 10, 64)
		f.mu.Lock()
		status, stall, arrived := f.status, f.stall, f.arrived
		if len(f.queue) > 0 {
			status, f.queue = f.queue[0], f.queue[1:]
		}
		f.attempts = append(f.attempts, size)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		if status == 0 {
			f.stored = append(f.stored, size)
		}
		f.mu.Unlock()
		if arrived != nil {
			select {
			case arrived <- struct{}{}:
			default:
			}
		}
		switch {
		case stall != nil:
			select {
			case <-stall:
			case <-r.Context().Done():
				// No response: a return would make net/http write a 200.
				panic(http.ErrAbortHandler)
			}
		case status != 0:
			if f.location != "" {
				w.Header().Set("Location", f.location)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, respText)
		case f.big:
			_, _ = w.Write(make([]byte, 1<<20))
		}
	}))
	f.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch s {
		case http.StateNew:
			f.open++
			f.conns++
		case http.StateClosed, http.StateHijacked:
			f.open--
		}
	}
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

func (f *fakeTarget) setStatus(status int) {
	f.mu.Lock()
	f.status = status
	f.mu.Unlock()
}

func (f *fakeTarget) got() (attempts, stored []uint64, auth []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.attempts), slices.Clone(f.stored), slices.Clone(f.auth)
}

func (f *fakeTarget) openConns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open
}

// connCount returns the number of connections that the server accepted. It does
// not go down when a connection closes.
func (f *fakeTarget) connCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns
}

func (f *fakeTarget) url() string {
	if f.alias != "" {
		return f.alias
	}
	return f.URL + "/put"
}

type pubEnv struct {
	spool  *Spool
	dir    string
	signer note.Signer
	logs   *bytes.Buffer
	clock  *fakeClock
	pub    *Publisher
	urls   []string
	dialed []string // the address, host and port of each target listener
}

// newPub makes a spool and a publisher for the targets. The publisher trusts the
// certificates of the targets; the clock is fixed and the jitter is 0.5, which
// gives the delay with no change.
func newPub(t *testing.T, interval time.Duration, targets []*fakeTarget, opts ...publishOption) *pubEnv {
	t.Helper()
	return newPubLists(t, interval, targets, nil, opts...)
}

// newPubLists is newPub with the private list of each target. lists can be nil
// or shorter than targets; a target with no entry has no list.
func newPubLists(t *testing.T, interval time.Duration, targets []*fakeTarget, lists [][]netip.Prefix, opts ...publishOption) *pubEnv {
	t.Helper()
	root, dir := newState(t)
	if os.Getenv(tokenVar) == "" { // the constructor needs a token
		t.Setenv(tokenVar, tokenMarker)
	}
	signer, verifier := noteKeys(t, testOrigin, 1)
	lg, buf := testLogger()
	pool := x509.NewCertPool()
	e := &pubEnv{dir: dir, signer: signer, logs: buf, clock: &fakeClock{time.Unix(1_700_000_000, 0)}}
	var pt []PublishTarget
	for i, f := range targets {
		pool.AddCert(f.Certificate())
		e.urls = append(e.urls, f.url())
		addr := f.Listener.Addr().String()
		host, port, err := net.SplitHostPort(addr)
		must(t, err)
		e.dialed = append(e.dialed, addr, host, port)
		var list []netip.Prefix
		if i < len(lists) {
			list = lists[i]
		}
		pt = append(pt, PublishTarget{URL: f.url(), TokenEnv: tokenVar, Private: list})
	}
	var err error
	e.spool, err = OpenSpool(root, lg, testOrigin, verifier, e.urls)
	must(t, err)
	base := func(c *publishConfig) {
		c.roots, c.now, c.jitter = pool, e.clock.now, func() float64 { return 0.5 }
		c.dialer = egresstest.Dialer(t, dialTimeout, netip.MustParseAddr("127.0.0.1"))
	}
	e.pub, err = newPublisher(e.spool, pt, interval, lg, append([]publishOption{base}, opts...)...)
	must(t, err)
	return e
}

func (e *pubEnv) add(t *testing.T, size uint64) {
	t.Helper()
	msg, err := SignCheckpoint(e.signer, size, testRoot())
	must(t, err)
	must(t, e.spool.Add(size, msg))
}

// assertClean fails if s has the token, the response text, or a part of a URL.
// It also fails if s has the address that the publisher dialed, also when the
// URL has an alias.
func (e *pubEnv) assertClean(t *testing.T, what, s string) {
	t.Helper()
	bad := append([]string{tokenMarker, respText}, e.dialed...)
	for _, raw := range e.urls {
		u, err := url.Parse(raw)
		must(t, err)
		bad = append(bad, raw, u.Host, u.Hostname())
	}
	for _, b := range bad {
		if strings.Contains(s, b) {
			t.Errorf("%s has %q: %s", what, b, s)
		}
	}
}

func withTimeout(d time.Duration) publishOption { return func(c *publishConfig) { c.timeout = d } }

// T-S-13: the lock-hold check, as a test. It uses several notes and the real
// publisher. An HTTPS target holds the request for the first note open.
// While a pass is in Send, Spool.Add returns. The test checks the overlap and
// not a time. Add returns while the pass still runs. The target stores no size
// above 1 until the test releases the held request. After the release, the
// pass sends the notes in increasing size. The cursor is the last size that
// the target stored.
func TestTS13AddDoesNotWaitForSlowTarget(t *testing.T) {
	const hang = 5 * time.Second
	a := newTarget(t)
	a.stall = make(chan struct{})
	a.arrived = make(chan struct{}, 1)
	e := newPub(t, time.Minute, []*fakeTarget{a}, withTimeout(30*time.Second))
	var release sync.Once
	free := func() { release.Do(func() { close(a.stall) }) }
	// The cleanups run in reverse order. This one runs before the close of the
	// server, which waits for the held request.
	t.Cleanup(free)
	for size := uint64(1); size <= 5; size++ {
		e.add(t, size)
	}
	msg, err := SignCheckpoint(e.signer, 6, testRoot())
	must(t, err)
	passDone := make(chan struct{})
	go func() {
		defer close(passDone)
		e.pub.pass()
	}()
	select {
	case <-a.arrived:
	case <-time.After(hang):
		t.Fatal("the publisher did not send")
	}
	addDone := make(chan error, 1)
	go func() { addDone <- e.spool.Add(6, msg) }()
	select {
	case err := <-addDone:
		must(t, err)
	case <-time.After(hang):
		t.Fatal("Add did not return while the publisher sent")
	}
	select {
	case <-passDone:
		t.Fatal("the pass ended before the target answered the first request")
	default:
	}
	if _, stored, _ := a.got(); !slices.Equal(stored, []uint64{1}) {
		t.Fatalf("stored = %v when Add returned, want only 1 (the request that is held)", stored)
	}
	free()
	select {
	case <-passDone:
	case <-time.After(2 * hang):
		t.Fatal("the pass did not end")
	}
	if _, stored, _ := a.got(); !slices.Equal(stored, []uint64{1, 2, 3, 4, 5}) {
		t.Fatalf("stored = %v, want 1 2 3 4 5", stored)
	}
	// Size 6 is above the limit of the pass, so the spool still has it.
	if _, err := os.Stat(filepath.Join(e.dir, noteName(6))); err != nil {
		t.Fatalf("the note of size 6 is not in the spool: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(e.dir, e.spool.cursorName(0))); err != nil || string(b) != "5" {
		t.Fatalf("cursor = %q, %v, want 5", b, err)
	}
}

// T-I-09: a target that is down for 3 intervals gets the 3 notes in order on
// recovery. The cursor moves only after a 2xx response.
func TestTI09_RecoverInOrder(t *testing.T) {
	a := newTarget(t)
	a.setStatus(http.StatusServiceUnavailable)
	e := newPub(t, time.Minute, []*fakeTarget{a})
	for size := uint64(1); size <= 3; size++ {
		e.add(t, size)
		e.pub.pass()
		e.clock.t = e.clock.t.Add(2 * time.Minute) // more than one interval and the backoff
	}
	attempts, stored, _ := a.got()
	if len(stored) != 0 || !slices.Equal(attempts, []uint64{1, 1, 1}) {
		t.Fatalf("while down: attempts %v, stored %v", attempts, stored)
	}
	if _, err := os.Stat(filepath.Join(e.dir, e.spool.cursorName(0))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the cursor moved before a 2xx response: %v", err)
	}
	a.setStatus(0)
	e.pub.pass()
	if _, stored, _ = a.got(); !slices.Equal(stored, []uint64{1, 2, 3}) {
		t.Fatalf("stored after recovery = %v, want 1 2 3 in order", stored)
	}
	if b, err := os.ReadFile(filepath.Join(e.dir, e.spool.cursorName(0))); err != nil || string(b) != "3" {
		t.Fatalf("cursor = %q, %v, want 3", b, err)
	}
}

// T-I-09: a target in backoff after a failure does not stop the publish to the
// other target. The down target waits for its backoff and is then tried again.
func TestTI09_DownTargetDoesNotBlockOthers(t *testing.T) {
	down, up := newTarget(t), newTarget(t)
	down.setStatus(http.StatusInternalServerError)
	e := newPub(t, time.Minute, []*fakeTarget{down, up})
	e.add(t, 1)
	e.pub.pass()
	// Send logs the failure. The pass adds no second line of class spool.
	var failed []string
	for _, l := range strings.Split(e.logs.String(), "\n") {
		if strings.Contains(l, "checkpoint publish failed") {
			failed = append(failed, l)
		}
	}
	if len(failed) != 1 || !strings.Contains(failed[0], "target=0 ") || strings.Contains(e.logs.String(), "class=spool") {
		t.Fatalf("want one failure line for target 0 and none of class spool: %s", e.logs)
	}
	e.add(t, 2)
	e.pub.pass() // the backoff of the down target has not ended
	downAttempts, _, _ := down.got()
	if _, stored, _ := up.got(); !slices.Equal(stored, []uint64{1, 2}) || !slices.Equal(downAttempts, []uint64{1}) {
		t.Fatalf("up stored %v, down attempts %v, want 1 2 and 1", stored, downAttempts)
	}
	e.clock.t = e.clock.t.Add(backoffStart)
	e.pub.pass()
	if downAttempts, _, _ = down.got(); !slices.Equal(downAttempts, []uint64{1, 1}) {
		t.Fatalf("down attempts = %v, want a new try after the backoff", downAttempts)
	}
}

// T-I-09: an entry that is not a note and cannot be deleted stays in the spool.
// An example is a directory that is not empty. Spool.Publish returns an error
// for it after each send got a 2xx. The error is not a fault of the targets, so
// the pass does not back them off. The spool counts the entry and the pass logs
// it again at each pass.
func TestTI09_EntryErrorDoesNotBackOffTargets(t *testing.T) {
	a, b := newTarget(t), newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a, b})
	e.add(t, 1)
	stuck := filepath.Join(e.dir, noteName(2))
	must(t, os.MkdirAll(filepath.Join(stuck, "inner"), 0o700))
	pass := func() {
		t.Helper()
		if wait, pending := e.pub.pass(); pending || wait != 0 {
			t.Fatalf("pass = %v, %v, want not pending", wait, pending)
		}
		for i, st := range e.pub.state {
			if st != (backoffState{}) {
				t.Errorf("target %d is in backoff: %+v", i, st)
			}
		}
	}
	pass()
	e.add(t, 3) // the clock stays, so a target in backoff gets no note
	pass()
	for i, f := range []*fakeTarget{a, b} {
		if _, stored, _ := f.got(); !slices.Equal(stored, []uint64{1, 3}) {
			t.Errorf("target %d stored %v, want 1 3 with no wait after the entry error", i, stored)
		}
	}
	if got := e.spool.Stats().Rejected; got != 1 { // one entry
		t.Errorf("rejected = %d, want 1", got)
	}
	if n := strings.Count(e.logs.String(), "refused an entry that is not a note"); n != 4 {
		t.Errorf("log has %d lines for the entry, want one for each target and pass: %s", n, e.logs)
	}
	if _, err := os.Stat(stuck); err != nil {
		t.Errorf("the entry is gone: %v", err)
	}
}

// T-I-09: only entry errors are no fault of the target. A send error, or an
// error of another kind joined with them, is one.
func TestTI09_EntryCount(t *testing.T) {
	entry := entryError{errors.New("entry")}
	other := errors.New("other")
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"no error":         {nil, 0},
		"one entry":        {errors.Join(entry), 1},
		"two entries":      {errors.Join(entry, entry), 2},
		"entry and other":  {errors.Join(entry, other), 0},
		"not joined":       {entry, 0},
		"send error":       {fmt.Errorf("send failed: %w", errPublishStatus), 0},
		"entry in a chain": {errors.Join(fmt.Errorf("wrapped: %w", entry)), 1},
	} {
		if got := entryCount(tc.err); got != tc.want {
			t.Errorf("%s: entryCount = %d, want %d", name, got, tc.want)
		}
	}
}

// T-I-09: a kept note with a persistent open error gives one Warn line. The
// line has the spool error text: the relative name and the rule of each error.
// It has no absolute path and no text of Send. The entry before the note joins
// its error.
func TestTI09_SpoolErrorWarnHasNameAndRule(t *testing.T) {
	e := newPub(t, time.Minute, []*fakeTarget{newTarget(t)})
	must(t, os.MkdirAll(filepath.Join(e.dir, noteName(1), "inner"), 0o700))
	e.add(t, 2)
	faultAt = func(step, name string) error {
		if step == "open" && name == noteName(2) {
			return &fs.PathError{Op: "open", Path: filepath.Join(e.dir, name), Err: syscall.EMFILE}
		}
		return nil
	}
	t.Cleanup(func() { faultAt = nil })
	e.pub.pass()
	var lines []string
	for _, l := range strings.Split(e.logs.String(), "\n") {
		if strings.Contains(l, "checkpoint publish failed") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("log has %d Warn lines, want 1: %s", len(lines), e.logs)
	}
	want := `error="checkpoint spool checkpoints/1.note: must be a regular file and not a symlink; ` +
		`checkpoint spool checkpoints/2.note: cannot be opened"`
	if !strings.Contains(lines[0], want) || !strings.Contains(lines[0], `class=spool`) {
		t.Errorf("Warn line = %s, want %s", lines[0], want)
	}
	for _, bad := range []string{e.dir, "send of size", "publish:", "EMFILE", "too many open files"} {
		if strings.Contains(lines[0], bad) {
			t.Errorf("Warn line has %q: %s", bad, lines[0])
		}
	}
}

// T-I-09: spoolText leaves out the errors of Send and keeps the others.
func TestTI09_SpoolTextSkipsSend(t *testing.T) {
	spool := errors.New("checkpoint spool checkpoints/2.note: cannot be opened")
	send := fmt.Errorf("checkpoint spool: send of size 2 to target 0 failed: %w", errPublishTransport)
	if got := spoolText(errors.Join(spool, send)); got != spool.Error() {
		t.Errorf("spoolText = %q, want %q", got, spool)
	}
	if got := spoolText(send); got != "" {
		t.Errorf("spoolText(send) = %q, want empty", got)
	}
}

// T-I-09: the backoff of target 0 ends while the pass sends to target 1. The
// pass returns a wait of 0, so Run does not need a Notify to try target 0. With
// no failed target, the pass is not pending, so Run does not loop.
func TestTI09_BackoffEndDuringOtherSend(t *testing.T) {
	a, b := newTarget(t), newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a, b})
	e.pub.backoff(0, e.clock.t) // target 0 waits 30 s
	e.add(t, 1)
	base, reads := e.clock.t, 0
	e.pub.now = func() time.Time {
		reads++
		if reads <= 2 { // the checks of target 0 and of target 1
			return base
		}
		return base.Add(2 * backoffStart) // after the send to target 1
	}
	wait, pending := e.pub.pass()
	if _, stored, _ := b.got(); !slices.Equal(stored, []uint64{1}) {
		t.Fatalf("target 1 stored %v, want 1", stored)
	}
	if !pending || wait != 0 {
		t.Fatalf("pass = %v, %v, want a wait of 0 and pending", wait, pending)
	}
	e.pub.now = e.clock.now
	e.clock.t = base.Add(2 * backoffStart)
	if wait, pending = e.pub.pass(); pending || wait != 0 {
		t.Fatalf("pass with no failed target = %v, %v, want not pending", wait, pending)
	}
	if _, stored, _ := a.got(); !slices.Equal(stored, []uint64{1}) {
		t.Fatalf("target 0 stored %v, want 1", stored)
	}
	if strings.Contains(e.logs.String(), "refused an entry") {
		t.Fatalf("a pass with no bad entry logged a refused entry: %s", e.logs)
	}
}

// T-I-09: the wait of a pass is the time to the earliest backoff end.
func TestTI09_PassWaitsForTheEarliestBackoffEnd(t *testing.T) {
	a, b := newTarget(t), newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a, b})
	e.add(t, 1)
	e.pub.state[0].next = e.clock.t.Add(60 * time.Second)
	e.pub.state[1].next = e.clock.t.Add(30 * time.Second)
	if wait, pending := e.pub.pass(); !pending || wait != 30*time.Second {
		t.Fatalf("pass = %v, %v, want 30s and pending", wait, pending)
	}
	for i, f := range []*fakeTarget{a, b} {
		if attempts, _, _ := f.got(); len(attempts) != 0 {
			t.Fatalf("target %d had attempts %v, want none", i, attempts)
		}
	}
}

// T-I-09: backoff of 30 s that doubles up to min(interval, 1 h), jitter of
// plus or minus 20 %, and a reset after a success.
func TestTI09_Backoff(t *testing.T) {
	a := newTarget(t)
	a.setStatus(http.StatusBadGateway)
	e := newPub(t, 5*time.Minute, []*fakeTarget{a})
	e.add(t, 1)
	for i, want := range []time.Duration{30, 60, 120, 240, 300, 300} {
		e.pub.pass()
		got := e.pub.state[0].next.Sub(e.clock.t)
		if d := got - want*time.Second; d < -time.Microsecond || d > time.Microsecond {
			t.Fatalf("wait %d = %v, want %v", i, got, want*time.Second)
		}
		e.clock.t = e.pub.state[0].next
	}
	a.setStatus(0)
	e.pub.pass()
	if e.pub.state[0] != (backoffState{}) {
		t.Fatalf("a success must reset the backoff: %+v", e.pub.state[0])
	}
	a.setStatus(http.StatusBadGateway)
	e.add(t, 2)
	e.pub.pass()
	if got := e.pub.state[0].next.Sub(e.clock.t); got < 29*time.Second || got > 31*time.Second {
		t.Fatalf("first wait after the reset = %v, want 30 s", got)
	}
}

// T-I-09: a 2xx response resets the backoff, also when a later note of the same
// call fails. The next wait is then 30 s and not a doubled value.
func TestTI09_SuccessResetsBackoffBeforeLaterFailure(t *testing.T) {
	a := newTarget(t)
	e := newPub(t, 5*time.Minute, []*fakeTarget{a})
	e.pub.backoff(0, e.clock.t)
	e.pub.backoff(0, e.clock.t)
	if e.pub.state[0].delay != 2*backoffStart {
		t.Fatalf("delay before the call = %v, want 60 s", e.pub.state[0].delay)
	}
	e.clock.t = e.pub.state[0].next
	e.add(t, 1)
	e.add(t, 2)
	a.queue = []int{0, http.StatusInternalServerError} // note 1: 2xx, note 2: fails
	e.pub.pass()
	if _, stored, _ := a.got(); !slices.Equal(stored, []uint64{1}) {
		t.Fatalf("stored = %v, want only note 1", stored)
	}
	if got := e.pub.state[0].delay; got != backoffStart {
		t.Fatalf("delay = %v, want %v after a 2xx and a failure", got, backoffStart)
	}
	if got := e.pub.state[0].next.Sub(e.clock.t); got < 29*time.Second || got > 31*time.Second {
		t.Fatalf("wait = %v, want 30 s", got)
	}
}

// T-I-09: the time of the next try starts at the end of the send and not at the
// start of the pass. The test clock moves 10 s each time that it is read.
func TestTI09_BackoffStartsAfterSend(t *testing.T) {
	a := newTarget(t)
	a.setStatus(http.StatusInternalServerError)
	e := newPub(t, 5*time.Minute, []*fakeTarget{a})
	e.add(t, 1)
	base, reads := e.clock.t, 0
	e.pub.now = func() time.Time {
		reads++
		return base.Add(time.Duration(reads-1) * 10 * time.Second)
	}
	e.pub.pass()
	if got := e.pub.state[0].next.Sub(base); got < 40*time.Second-time.Microsecond {
		t.Fatalf("next try is %v after the start of the pass, want 40 s or more", got)
	}
}

// T-I-09: the delay stops at the cap, and the jitter does not move a wait above
// the cap. Between the floor of 30 s and the cap, the jitter spreads the wait
// by plus or minus 20 %. At the first wait, the lower half of the jitter range
// gives the floor. At the cap, the upper half gives the cap.
func TestTI09_BackoffCapAndJitter(t *testing.T) {
	a := newTarget(t)
	e := newPub(t, 24*time.Hour, []*fakeTarget{a})
	wait := func(j float64) time.Duration {
		e.pub.jitter = func() float64 { return j }
		e.pub.backoff(0, e.clock.t)
		return e.pub.state[0].next.Sub(e.clock.t)
	}
	near := func(got, want time.Duration) bool {
		return got >= want-time.Microsecond && got <= want+time.Microsecond
	}
	// Two backoffs give the delays 30 s and 60 s.
	e.pub.backoff(0, e.clock.t)
	e.pub.backoff(0, e.clock.t)
	// The next delay is 120 s, then 240 s.
	if got, want := wait(0), 96*time.Second; !near(got, want) {
		t.Errorf("lowest wait below the cap = %v, want %v", got, want)
	}
	if got, want := wait(0.75), 264*time.Second; !near(got, want) {
		t.Errorf("wait above the delay and below the cap = %v, want %v", got, want)
	}
	for range 12 {
		e.pub.backoff(0, e.clock.t)
	}
	if e.pub.state[0].delay != time.Hour {
		t.Fatalf("delay = %v, want the cap of 1 h for a 24 h interval", e.pub.state[0].delay)
	}
	for _, j := range []float64{0, 0.25, 0.5, 0.75, 0.999999} {
		if got := wait(j); got < 48*time.Minute-time.Microsecond || got > time.Hour {
			t.Fatalf("jitter %v: wait %v is not between 48 min and the cap of 1 h", j, got)
		}
	}
	if got := wait(0); !near(got, 48*time.Minute) {
		t.Fatalf("lowest wait = %v, want 48m0s", got)
	}
	if got := wait(0.999999); got != time.Hour {
		t.Fatalf("highest wait = %v, want the cap of 1 h", got)
	}
}

// T-S-13: with an interval of 30 s, the cap and the floor are both 30 s. The
// wait is 30 s for every jitter, and a target that failed is not tried again
// before 30 s. With an interval of 1 m and jitter 0, the first wait is 30 s and
// not 24 s.
func TestTS13_FailedTargetWaitsForTheFloor(t *testing.T) {
	a := newTarget(t)
	a.setStatus(http.StatusInternalServerError)
	e := newPub(t, backoffStart, []*fakeTarget{a})
	e.add(t, 1)
	for _, j := range []float64{0, 0.5, 0.999999} {
		e.pub.state[0] = backoffState{}
		e.pub.jitter = func() float64 { return j }
		e.pub.backoff(0, e.clock.t)
		if got := e.pub.state[0].next.Sub(e.clock.t); got != backoffStart {
			t.Errorf("jitter %v: wait = %v, want %v", j, got, backoffStart)
		}
	}
	e.pub.interval = time.Minute // without the floor, the first wait is 24 s
	e.pub.state[0] = backoffState{}
	e.pub.jitter = func() float64 { return 0 }
	e.pub.backoff(0, e.clock.t)
	if got := e.pub.state[0].next.Sub(e.clock.t); got != backoffStart {
		t.Errorf("interval 1 m, jitter 0: wait = %v, want %v", got, backoffStart)
	}
	e.pub.interval = backoffStart
	e.pub.state[0] = backoffState{}
	e.pub.pass()
	e.clock.t = e.clock.t.Add(backoffStart - time.Second)
	e.pub.pass()
	if attempts, _, _ := a.got(); !slices.Equal(attempts, []uint64{1}) {
		t.Fatalf("attempts = %v after 29 s, want one try", attempts)
	}
	e.clock.t = e.clock.t.Add(time.Second)
	e.pub.pass()
	if attempts, _, _ := a.got(); !slices.Equal(attempts, []uint64{1, 1}) {
		t.Fatalf("attempts = %v after 30 s, want a second try", attempts)
	}
}

// T-I-09: the defaults are the limits of SEC-17.
func TestTI09_Limits(t *testing.T) {
	a, b := newTarget(t), newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a, b})
	targets := []PublishTarget{{URL: a.url(), TokenEnv: tokenVar}, {URL: b.url(), TokenEnv: tokenVar}}
	p, err := NewPublisher(e.spool, targets, time.Minute, nil)
	must(t, err)
	if p.timeout != 30*time.Second || len(p.clients) != 2 {
		t.Fatalf("limits: timeout %v, %d clients, want 30 s and 2", p.timeout, len(p.clients))
	}
	for i, c := range p.clients {
		tr := c.Transport.(*http.Transport)
		if tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || tr.MaxIdleConnsPerHost != 1 || tr.MaxIdleConns != 1 {
			t.Fatalf("target %d limits: %v %v %v %v", i, tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout, tr.MaxIdleConnsPerHost, tr.MaxIdleConns)
		}
		if tr.IdleConnTimeout != 90*time.Second || tr.MaxResponseHeaderBytes != 16<<10 {
			t.Fatalf("target %d limits: idle timeout %v, header bytes %d, want 90 s and 16 KiB", i, tr.IdleConnTimeout, tr.MaxResponseHeaderBytes)
		}
		if tr.Proxy != nil || c.CheckRedirect == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 ||
			tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil {
			t.Fatalf("target %d: the transport must have no proxy, no redirect, verified TLS 1.2 or later, and the system roots", i)
		}
	}
	if _, err := NewPublisher(e.spool, nil, time.Minute, nil); err == nil {
		t.Fatal("targets that differ from the spool must be an error")
	}
}

// T-I-09: the constructor refuses an interval that is not positive and a token
// that is empty or not set. The error names neither the variable nor a token.
func TestTI09_NewPublisherRefusesBadInput(t *testing.T) {
	a := newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a})
	for _, interval := range []time.Duration{0, -time.Minute} {
		if _, err := NewPublisher(e.spool, []PublishTarget{{URL: a.url(), TokenEnv: tokenVar}}, interval, nil); err == nil {
			t.Errorf("interval %v: want an error", interval)
		}
	}
	const unsetVar, emptyVar = "TLOG_TEST_PUBLISH_NOT_SET", "TLOG_TEST_PUBLISH_EMPTY"
	t.Setenv(emptyVar, "")
	for _, name := range []string{unsetVar, emptyVar} {
		_, err := NewPublisher(e.spool, []PublishTarget{{URL: a.url(), TokenEnv: name}}, time.Minute, nil)
		if err == nil {
			t.Fatalf("token variable %s: want an error", name)
		}
		for _, bad := range []string{name, tokenMarker, "TLOG_TEST"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("error has %q: %v", bad, err)
			}
		}
		if !strings.Contains(err.Error(), "target 0") {
			t.Errorf("error does not name the target index: %v", err)
		}
	}
}

// T-S-13: the constructor refuses an interval below 30 s, the start of the
// backoff, and accepts 30 s.
func TestTS13_NewPublisherIntervalFloor(t *testing.T) {
	a := newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a})
	targets := []PublishTarget{{URL: a.url(), TokenEnv: tokenVar}}
	for _, interval := range []time.Duration{time.Nanosecond, backoffStart - time.Second, backoffStart - time.Nanosecond} {
		if _, err := NewPublisher(e.spool, targets, interval, nil); err == nil {
			t.Errorf("interval %v: want an error", interval)
		}
	}
	for _, interval := range []time.Duration{backoffStart, backoffStart + time.Nanosecond} {
		if _, err := NewPublisher(e.spool, targets, interval, nil); err != nil {
			t.Errorf("interval %v: %v", interval, err)
		}
	}
}

// T-S-13: the constructor refuses two targets with the same URL. Send takes the
// first target with a URL, so the second target would never get a request. The
// error has no URL.
func TestTS13_NewPublisherRefusesDuplicateURLs(t *testing.T) {
	a, b := newTarget(t), newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a, b})
	root, _ := newState(t)
	_, verifier := noteKeys(t, testOrigin, 1)
	for name, urls := range map[string][]string{
		"same target twice":   {a.url(), a.url()},
		"equal after another": {a.url(), b.url(), a.url()},
	} {
		t.Run(name, func(t *testing.T) {
			var targets []PublishTarget
			for _, u := range urls {
				targets = append(targets, PublishTarget{URL: u, TokenEnv: tokenVar})
			}
			spool, err := OpenSpool(root, nil, testOrigin, verifier, urls)
			must(t, err)
			p, err := NewPublisher(spool, targets, time.Minute, nil)
			if err == nil || p != nil {
				t.Fatalf("publisher is nil: %v, error %v, want an error and no publisher", p == nil, err)
			}
			e.assertClean(t, "error", err.Error())
		})
	}
	_, err := NewPublisher(e.spool, []PublishTarget{{URL: a.url(), TokenEnv: tokenVar}, {URL: b.url(), TokenEnv: tokenVar}}, time.Minute, nil)
	must(t, err) // two different URLs are not a duplicate
}

// T-I-09: a target that stalls gives a timeout error with a fixed class.
func TestTI09_PublishTimeout(t *testing.T) {
	a := newTarget(t)
	a.stall = make(chan struct{})
	t.Cleanup(func() { close(a.stall) }) // runs before the close of the server
	e := newPub(t, time.Minute, []*fakeTarget{a}, withTimeout(50*time.Millisecond))
	e.add(t, 1)
	if err := e.spool.Publish(0, e.pub); !errors.Is(err, errPublishTimeout) {
		t.Fatalf("err = %v, want a timeout", err)
	}
}

// T-S-13: a redirect is a failed publish and the second server gets no request.
func TestTS13_NoRedirect(t *testing.T) {
	second := newTarget(t)
	a := newTarget(t)
	a.location = second.URL + "/put"
	a.setStatus(http.StatusTemporaryRedirect)
	e := newPub(t, time.Minute, []*fakeTarget{a})
	e.add(t, 1)
	err := e.spool.Publish(0, e.pub)
	if !errors.Is(err, errPublishRedirect) {
		t.Fatalf("err = %v, want a refused redirect", err)
	}
	if attempts, _, _ := second.got(); len(attempts) != 0 {
		t.Fatal("the redirect target got a request")
	}
	if !strings.Contains(e.logs.String(), "status=307") {
		t.Fatalf("log has no status of the redirect: %s", e.logs)
	}
}

// T-S-13: Send contacts only a configured URL. A URL that is not configured has
// its own error class and one log line with no URL.
func TestTS13_OnlyConfiguredURLs(t *testing.T) {
	a := newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a})
	err := e.pub.Send(a.URL+"/other", 1, []byte("x\n1\n"))
	if !errors.Is(err, errPublishNotConfig) || err.Error() != "publish: target not configured" {
		t.Fatalf("err = %v, want the class target not configured", err)
	}
	if attempts, _, _ := a.got(); len(attempts) != 0 {
		t.Fatal("a URL that is not configured got a request")
	}
	if want := `target=-1 status=0 class="target not configured"`; strings.Count(e.logs.String(), want) != 1 {
		t.Fatalf("log = %q, want one line with %q", e.logs, want)
	}
	e.assertClean(t, "error", err.Error())
	e.assertClean(t, "log", e.logs.String())
}

// T-S-13: the proxy of the environment is not used. The target has a name that
// the proxy rule does not skip (a loopback host is skipped), and the dial goes
// to the test server.
func TestTS13_NoProxy(t *testing.T) {
	var proxied int
	var mu sync.Mutex
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		proxied++
		mu.Unlock()
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	a := newTarget(t)
	_, port, _ := strings.Cut(strings.TrimPrefix(a.URL, "https://"), ":")
	a.alias = "https://example.com:" + port + "/put" // example.com is in the certificate of the test server
	req, _ := http.NewRequest(http.MethodPut, a.alias, nil)
	if u, err := http.ProxyFromEnvironment(req); err != nil || u == nil {
		t.Fatalf("the test needs a proxy for %s: %v, %v", a.alias, u, err)
	}
	e := newPub(t, time.Minute, []*fakeTarget{a}, func(c *publishConfig) { c.dialAddr = func(string) string { return a.Listener.Addr().String() } })
	e.add(t, 1)
	must(t, e.spool.Publish(0, e.pub))
	mu.Lock()
	defer mu.Unlock()
	if _, stored, _ := a.got(); proxied != 0 || !slices.Equal(stored, []uint64{1}) {
		t.Fatalf("proxy got %d requests, target stored %v", proxied, stored)
	}
}

// T-S-13: a certificate that the roots do not trust is a failed publish.
func TestTS13_UntrustedCertificate(t *testing.T) {
	a := newTarget(t)
	e := newPub(t, time.Minute, []*fakeTarget{a}, func(c *publishConfig) { c.roots = x509.NewCertPool() })
	e.add(t, 1)
	err := e.spool.Publish(0, e.pub)
	if !errors.Is(err, errPublishTransport) {
		t.Fatalf("err = %v, want a transport failure", err)
	}
	if attempts, _, _ := a.got(); len(attempts) != 0 {
		t.Fatal("the target got a request over an untrusted connection")
	}
	e.assertClean(t, "error", err.Error())
}

// T-S-13: a connect to a link-local address is refused before the connect, and
// the error has a fixed class.
func TestTS13_LinkLocalRefused(t *testing.T) {
	a := newTarget(t)
	a.alias = "https://169.254.169.254/put"
	e := newPub(t, time.Minute, []*fakeTarget{a}, releaseDialer)
	e.add(t, 1)
	err := e.spool.Publish(0, e.pub)
	if !errors.Is(err, errPublishAddress) {
		t.Fatalf("err = %v, want a refused address", err)
	}
	e.assertClean(t, "error", err.Error())
}

// T-S-13: the publisher reads at most 4 KiB of a response body and closes it.
type endless struct {
	read   int
	closed bool
}

func (r *endless) Read(p []byte) (int, error) { r.read += len(p); return len(p), nil }
func (r *endless) Close() error               { r.closed = true; return nil }

func TestTS13_ResponseBodyLimit(t *testing.T) {
	r := &endless{}
	drainBody(r)
	if r.read > 4096 || !r.closed {
		t.Fatalf("read %d bytes, closed %v, want at most 4096 and closed", r.read, r.closed)
	}
	a := newTarget(t)
	a.big = true
	e := newPub(t, time.Minute, []*fakeTarget{a})
	e.add(t, 1)
	must(t, e.spool.Publish(0, e.pub)) // a body of 1 MiB does not break the publish
}

// T-S-13: the token is in the Authorization header only. It is read one time at
// start. The token, the URLs, and the response text are in no log line and no
// error, and a log line has the target index, the status, and the error class.
func TestTS13_TokenAndErrors(t *testing.T) {
	checkTokenAndErrors(t)
}

// slowSetup makes each connection of each target wait 100 ms before it
// starts. The wait is in the control function, so it comes before the dial.
func slowSetup(c *publishConfig) {
	c.dialerFor = func(_ int, d *net.Dialer) *net.Dialer {
		slow := *d
		guard := d.ControlContext
		slow.ControlContext = func(ctx context.Context, network, address string, rc syscall.RawConn) error {
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
			return guard(ctx, network, address, rc)
		}
		return &slow
	}
}

// T-S-13: the checks of the test above, with a slow start of each connection.
func TestTS13_TokenAndErrorsSlowSetup(t *testing.T) {
	checkTokenAndErrors(t, slowSetup)
}

// T-S-13: the stall target sends no response bytes when its request context
// ends. The client half-closes the TLS connection after the request arrived.
// A handler that returns would write a 200 response before it closes.
func TestTS13_StallTargetSendsNoResponse(t *testing.T) {
	f := newTarget(t)
	f.stall = make(chan struct{})
	f.arrived = make(chan struct{}, 1)
	t.Cleanup(func() { close(f.stall) })
	pool := x509.NewCertPool()
	pool.AddCert(f.Certificate())
	conn, err := tls.Dial("tcp", f.Listener.Addr().String(), &tls.Config{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "PUT /put HTTP/1.1\r\nHost: "+f.Listener.Addr().String()+"\r\nContent-Length: 1\r\n\r\n1"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not reach the handler")
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// The deadline only bounds a hang. The check is on the bytes that we read.
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if len(got) != 0 {
		t.Fatalf("read %d bytes %q, want none", len(got), got)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the server did not end the request: %v", err)
	}
}

func checkTokenAndErrors(t *testing.T, opts ...publishOption) {
	t.Helper()
	t.Setenv(tokenVar, tokenMarker)
	ok, status500, redirect, stall, linkLocal := newTarget(t), newTarget(t), newTarget(t), newTarget(t), newTarget(t)
	status500.setStatus(http.StatusInternalServerError)
	redirect.setStatus(http.StatusFound)
	redirect.location = ok.URL
	stall.stall = make(chan struct{})
	stall.arrived = make(chan struct{}, 1)
	t.Cleanup(func() { close(stall.stall) })
	linkLocal.alias = "https://169.254.169.254:8443/put"
	// The default timeout bounds the targets that answer. The deadline of the
	// stall target ends after its request reached the handler. The channel
	// fired closes just before that end.
	fired := make(chan struct{})
	stallDeadline := func(i int, timeout time.Duration) (context.Context, context.CancelFunc) {
		if i != 3 {
			return context.WithTimeout(context.Background(), timeout)
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		go func() {
			select {
			case <-stall.arrived:
				close(fired)
				cancel(context.DeadlineExceeded)
			case <-ctx.Done():
			}
		}()
		return ctx, func() { cancel(context.Canceled) }
	}
	e := newPub(t, time.Minute, []*fakeTarget{ok, status500, redirect, stall, linkLocal},
		append([]publishOption{func(c *publishConfig) { c.requestCtx = stallDeadline }}, opts...)...)
	t.Setenv(tokenVar, "changed-after-start")
	e.add(t, 1)
	for i := range e.urls {
		err := e.spool.Publish(i, e.pub)
		if (err == nil) != (i == 0) {
			t.Fatalf("target %d: err = %v", i, err)
		}
		if i == 3 {
			select {
			case <-fired:
			default:
				t.Error("the stall deadline did not end because the request arrived")
			}
		}
		if err != nil {
			e.assertClean(t, "error of target "+strconv.Itoa(i), err.Error())
		}
	}
	for i, f := range []*fakeTarget{ok, status500, redirect, stall} {
		if _, _, auth := f.got(); !slices.Equal(auth, []string{"Bearer " + tokenMarker}) {
			t.Errorf("target %d: Authorization = %q, want the token that was read at start", i, auth)
		}
	}
	e.assertClean(t, "log", e.logs.String())
	for _, want := range []string{`target=1 status=500 class="status not 2xx"`, `target=2 status=302 class="redirect refused"`,
		"target=3 status=0 class=timeout", `target=4 status=0 class="address refused"`} {
		if !strings.Contains(e.logs.String(), want) {
			t.Errorf("log has no %q: %s", want, e.logs)
		}
	}
}

// T-I-09: Run publishes to each target after Notify. When the context ends, Run
// stops and closes the idle connection of each target.
func TestTI09_RunPublishesAndStops(t *testing.T) {
	targets := []*fakeTarget{newTarget(t), newTarget(t)}
	e := newPub(t, time.Minute, targets)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.pub.Run(ctx); close(done) }()
	e.add(t, 1)
	e.pub.Notify()
	for i, f := range targets {
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, stored, _ := f.got(); len(stored) == 1 {
				break
			} else if time.Now().After(deadline) {
				t.Fatalf("Run did not publish the note to target %d", i)
			}
		}
		if n := f.openConns(); n != 1 {
			t.Fatalf("target %d: open connections while Run waits = %d, want the 1 idle connection", i, n)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
	for i, f := range targets {
		for deadline := time.Now().Add(10 * time.Second); f.openConns() != 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("Run did not close the idle connection of target %d", i)
			}
		}
	}
}
