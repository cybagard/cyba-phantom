package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/listener"
	"github.com/cybagard/cyba-phantom/internal/sensortime"
	"github.com/cybagard/cyba-phantom/internal/session"
	"github.com/cybagard/cyba-phantom/internal/store"
	"github.com/cybagard/cyba-phantom/internal/testutil"
	"github.com/cybagard/cyba-phantom/internal/tlog"
)

const decoyName = "decoy.host.zz"

// refusedRows counts the refused events of the store of p on its own
// connection. It returns 0 when it cannot read the store.
func refusedRows(p startParams) (n int) {
	root, err := os.OpenRoot(p.Root)
	if err != nil {
		return 0
	}
	defer root.Close()
	db, err := store.Open(root, p.StorePath, store.Options{Reserved: p.Reserved})
	if err != nil {
		return 0
	}
	defer db.Close()
	if db.QueryRow("SELECT count(*) FROM event WHERE kind = 'refused'").Scan(&n) != nil {
		return 0
	}
	return n
}

// T-U-30, T-U-18: the real serve stores a request event, a refused event and
// their session rows with S. The wall clock of the source is 2 d before the
// host time. At the first start, S is that wall time. So a stored time from
// the host wall clock is 2 d after S.
func TestTU30_ListenerEventsAndSessionRowsCarryS(t *testing.T) {
	const ahead = 48 * time.Hour
	https, plain, caAddr := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), caAddr)
	p := tempState(t, cfg)
	ca, _ := cfg.Get("acme.ca")
	seedCache(t, p, ca.Str)
	d := realDeps
	d.startClock = func(w *store.Writer) error {
		src := sensortime.DefaultSource()
		src.Wall = func() time.Time { return time.Now().Add(-ahead) }
		return w.StartClock(src)
	}
	lo := time.Now().Add(-ahead).UnixMilli()
	r := launchServe(t, cfg, p, d)
	r.waitStarted(t)
	addr := https.Addr().String()
	dialer := &net.Dialer{Timeout: netWait}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: decoyName, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(netWait))
	req, _ := http.NewRequest(http.MethodGet, "https://"+decoyName+"/", nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	conn.Close()
	// The refused handshake: a name that is not configured.
	if _, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: "other.example.com", InsecureSkipVerify: true}); err == nil {
		t.Fatal("a handshake for a name that is not configured worked")
	}
	// The server makes no refused event while it closes. So wait for the row.
	testutil.WaitFor(t, func() bool { return refusedRows(p) > 0 }, 10*time.Second)
	r.cancel()
	<-r.done
	hi := time.Now().Add(-ahead).UnixMilli()

	withState(t, p, p.StorePath, func(db *sql.DB) {
		for _, kind := range []string{"request", "refused"} {
			var n int
			var first, last int64
			err := db.QueryRow("SELECT count(*), coalesce(min(ts), 0), coalesce(max(ts), 0) FROM event WHERE kind = ?", kind).Scan(&n, &first, &last)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				t.Errorf("no %s event stored", kind)
			}
			if n > 0 && (first < lo || last > hi) {
				t.Errorf("%s event ts in [%d, %d], want S in [%d, %d]", kind, first, last, lo, hi)
			}
		}
		var n int
		var first, last int64
		if err := db.QueryRow("SELECT count(*), coalesce(min(first_seen), 0), coalesce(max(last_seen), 0) FROM session").Scan(&n, &first, &last); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Error("no session row stored")
		}
		if n > 0 && (first < lo || last > hi) {
			t.Errorf("session times in [%d, %d], want S in [%d, %d]", first, last, lo, hi)
		}
	})
}

// T-U-30: decoyHandler gives the bait handler the event clock. The clock here
// is 2 d before the host time. The bait handler has a bundle. It answers the
// unknown host with the fixed 404 page and writes the request event. The
// event ts is the clock time.
func TestTU30_DecoyHandlerGivesBaitTheEventClock(t *testing.T) {
	old := bundleTrust
	t.Cleanup(func() { bundleTrust = old })
	bundleTrust = testTrust
	dir := t.TempDir()
	mustOK(t, os.Chmod(dir, 0o700))
	putBundle(t, dir, bundleFile, archiveOf(t, referenceFiles()...), seedKey(goodSeed))
	p := startParams{Root: dir, StorePath: "events.db", TlogDir: "tlog", Origin: "test/origin", CacheDir: "certs",
		BundlePath: bundleFile, Reserved: []string{"tlog", "certs", "bundle"}, Interval: time.Hour, MaxBytes: 1 << 30}
	q, err := event.NewQueue(16, event.NewCounters())
	mustOK(t, err)
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := start(p, q, realDeps, lg)
	b := startBundle(p, s, q, lg)
	https, plain, caAddr := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), caAddr)
	at := time.Now().Add(-48 * time.Hour).Truncate(time.Millisecond)
	// The handler gets its own queue. The store writer then takes no event.
	bq, err := event.NewQueue(16, event.NewCounters())
	mustOK(t, err)
	h := decoyHandler(cfg, b, s, bq, nil, func() time.Time { return at })
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = "unrouted.example"
	h.ServeHTTP(httptest.NewRecorder(), r)
	evs := bq.Drain()
	s.Stop()
	if len(evs) != 1 || evs[0].Kind() != event.KindRequest || evs[0].Record().TS != at.UnixMilli() {
		t.Errorf("%d events, want one request event with ts %d (the clock)", len(evs), at.UnixMilli())
	}
}

// wallUse is one allowed time.Now site (ADR-043 decision 1). It has the file
// and the function or var that holds the site. It also has the reason that
// the site stores no time. Each entry allows one site.
type wallUse struct{ file, fn, why string }

var wallUses = []wallUse{
	{"cmd/phantom/main.go", "run", "bundle expires and TLS validity: external times"},
	{"cmd/phantom/retire.go", "retireNow", "no store and no S: dates the retire record"},
	{"internal/event/record.go", "NewEvent", "nil default for a caller with no S: the listener and bait pass S"},
	{"internal/bait/handler.go", "capStart", "monotonic: elapsed time of the callback cap only"},
	{"internal/bait/handler.go", "NewWithDayKey", "nil clock default: no store or a stop marker, so no row is written"},
	{"internal/listener/server.go", "serverStart", "monotonic: elapsed time only"},
	{"internal/listener/static.go", "CertSource.warnExpiry", "TLS validity"},
}

// timeNames gives the local names of the "time" imports of f. A name is
// "time", an alias, or "." for a dot import.
func timeNames(f *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p != "time" {
			continue
		}
		name := "time"
		if im.Name != nil {
			name = im.Name.Name
		}
		names[name] = true
	}
	return names
}

// declName gives the name of a func ("Type.Method" for a method) or of a var.
// A var gives the name of the spec that holds the position at.
func declName(d ast.Decl, at token.Pos) string {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if d.Recv == nil || len(d.Recv.List) == 0 {
			return d.Name.Name
		}
		typ := d.Recv.List[0].Type
		if s, ok := typ.(*ast.StarExpr); ok {
			typ = s.X
		}
		if id, ok := typ.(*ast.Ident); ok {
			return id.Name + "." + d.Name.Name
		}
	case *ast.GenDecl:
		for _, s := range d.Specs {
			if v, ok := s.(*ast.ValueSpec); ok && v.Pos() <= at && at < v.End() {
				return v.Names[0].Name
			}
		}
	}
	return "?"
}

// T-U-30: each time.Now of internal/bait, internal/event, internal/listener
// and cmd/phantom is in wallUses by file and function, and has a comment. The
// test finds the "time" import of each file, also under an alias or as a dot
// import.
func TestTU30TimeNowUsesAreTheListedWallUses(t *testing.T) {
	found := map[[2]string]int{}
	for _, dir := range []string{".", "../../internal/bait", "../../internal/event", "../../internal/listener"} {
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, de := range files {
			if !strings.HasSuffix(de.Name(), ".go") || strings.HasSuffix(de.Name(), "_test.go") {
				continue
			}
			file := filepath.ToSlash(filepath.Join("cmd/phantom", dir, de.Name()))
			if dir != "." {
				file = strings.TrimPrefix(filepath.ToSlash(filepath.Join(dir, de.Name())), "../../")
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, filepath.Join(dir, de.Name()), nil, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			names := timeNames(f)
			if len(names) == 0 {
				continue
			}
			commented := map[int]bool{}
			for _, g := range f.Comments {
				for l := fset.Position(g.Pos()).Line; l <= fset.Position(g.End()).Line; l++ {
					commented[l] = true
				}
			}
			sels := map[*ast.Ident]bool{} // the Sel of each selector
			for _, d := range f.Decls {
				ast.Inspect(d, func(n ast.Node) bool {
					at := token.NoPos
					switch n := n.(type) {
					case *ast.SelectorExpr:
						sels[n.Sel] = true
						if id, ok := n.X.(*ast.Ident); ok && id.Name != "." && names[id.Name] && n.Sel.Name == "Now" {
							at = n.Pos()
						}
					case *ast.Ident:
						// Dot import: an undeclared Now is time.Now.
						if names["."] && n.Name == "Now" && n.Obj == nil && !sels[n] {
							at = n.Pos()
						}
					}
					if at == token.NoPos {
						return true
					}
					line := fset.Position(at).Line
					if !commented[line] && !commented[line-1] {
						t.Errorf("%s:%d: time.Now has no comment on its line or the line above", file, line)
					}
					found[[2]string{file, declName(d, at)}]++
					return true
				})
			}
		}
	}
	for _, u := range wallUses {
		key := [2]string{u.file, u.fn}
		switch n := found[key]; {
		case n == 0:
			t.Errorf("%s %s: the list has this entry (%s) but the code has no time.Now there", u.file, u.fn, u.why)
		case n != 1:
			t.Errorf("%s %s: %d time.Now sites, the list says 1", u.file, u.fn, n)
		}
		delete(found, key)
	}
	for key, n := range found {
		t.Errorf("%s %s: %d time.Now not in the list of wall uses", key[0], key[1], n)
	}
}

// syncBuf is a writer that the serve goroutine and the test use at the same time.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// startWriter is a writer that closes started when the text written so far holds the start line.
// The line can come in more than one Write call. The named field `text` stops a caller from using the Write of
// syncBuf, which does not look for the start line. After started closes, Write does not scan the text again.
type startWriter struct {
	text    syncBuf
	started chan struct{}
	signal  sync.Once // closes started one time
	at      time.Time // the start line time; read it after started closes
}

func newStartWriter() *startWriter { return &startWriter{started: make(chan struct{})} }

// String returns the text written so far.
func (w *startWriter) String() string { return w.text.String() }

// hasStarted reports, without blocking, whether the writer has the start line. A wait that sees the end
// of serve or of the child calls hasStarted after it saw that end. When serve or the child writes the line
// and then ends, both channels are ready, and select picks one at random.
func (w *startWriter) hasStarted() bool {
	select {
	case <-w.started:
		return true
	default:
		return false
	}
}

// Write has one caller at a time: the writer of stdout of serve, or the copy of the child output.
func (w *startWriter) Write(p []byte) (int, error) {
	n, err := w.text.Write(p)
	if !w.hasStarted() && strings.Contains(w.text.String(), "phantom: started") {
		w.signal.Do(func() { w.at = time.Now(); close(w.started) })
	}
	return n, err
}

// startWait is what a test needs to wait for the start line of serve or of the child.
type startWait struct {
	who   string          // "serve" or "the child"
	out   *startWriter    // the stdout of who
	ended <-chan struct{} // closes when who ends
	info  func() string   // the exit and stderr of who. It runs after ended closed.
	// stderr gives the stderr of who so far. It can run at any time.
	stderr func() string
}

// startLineWait is the time that a test waits for the start line, or for a
// later point of serve. A start took 4.3 s under disk load, so the time is much
// longer than that.
const startLineWait = 30 * time.Second

// until waits until ready closes, or until who ends. ready is the start line, or a later point of serve.
// When who ends first, the test fails, with one message for an end before the start line and one for
// an end after it. An end after the start line is not a failure when afterOK is true. Then the test goes on.
// When startLineWait passes first, the test fails. The message has the stdout
// and the stderr so far.
func (w startWait) until(t *testing.T, ready <-chan struct{}, afterOK bool) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(startLineWait):
		t.Fatalf("%s did not reach the point that the test waits for in %v; stdout %q; stderr %q", w.who, startLineWait, w.out.String(), w.stderr())
	case <-w.ended:
		switch {
		case !w.out.hasStarted():
			t.Fatalf("%s ended before the start line: %s", w.who, w.info())
		case !afterOK:
			t.Fatalf("%s ended after the start line, before the point that the test waits for: %s", w.who, w.info())
		}
	}
}

// trackedListener is a listener that the test opened. It notes when serve takes it through the listen seam.
// It also notes when it is closed.
type trackedListener struct {
	net.Listener
	bypass        bool // the listen seam does not give it to serve. It only holds its address.
	taken, closed atomic.Bool
	asked         atomic.Int64 // the place of its address in the listen calls of serve, from 1. 0: serve did not ask.
}

func (l *trackedListener) Close() error { l.closed.Store(true); return l.Listener.Close() }

// isBound reports whether serve took the listener and has not closed it.
func (l *trackedListener) isBound() bool { return l.taken.Load() && !l.closed.Load() }

var (
	seamsMu   sync.Mutex
	testSeams = map[*testing.T]*seams{}
)

// seamsOf returns the seams that the helpers of t set. A nil field gives the
// default step. The entry ends with the test. Set the fields before the
// launch. A launch takes a copy.
func seamsOf(t *testing.T) *seams {
	seamsMu.Lock()
	defer seamsMu.Unlock()
	sm, ok := testSeams[t]
	if !ok {
		sm = &seams{}
		testSeams[t] = sm
		t.Cleanup(func() {
			seamsMu.Lock()
			defer seamsMu.Unlock()
			delete(testSeams, t)
		})
	}
	return sm
}

// openListeners opens the https and the http listener on a loopback port. It keeps them open until the test
// ends. It sets the listen seam of t (see seamsOf).
// A listen call for the address of one of them gives that
// listener. Any other address goes to the earlier listen seam of t, or to the
// default. So no port is closed and bound again.
// It also gives an address for the ACME CA. The host is a name below .invalid.
// RFC 6761 reserves that name, but Go still looks it up. On Linux, Go asks
// for A and AAAA, for the name and for the name with each search domain.
// With no network, the lookup fails in under 1 ms.
func openListeners(t *testing.T) (https, plain *trackedListener, ca string) {
	t.Helper()
	open := func() *trackedListener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l := &trackedListener{Listener: ln}
		t.Cleanup(func() { l.Close() })
		return l
	}
	https, plain = open(), open()
	byAddr := map[string]*trackedListener{https.Addr().String(): https, plain.Addr().String(): plain}
	var asks atomic.Int64
	sm := seamsOf(t)
	prev := sm.listen
	sm.listen = func(network, addr string) (net.Listener, error) {
		old := seams{listen: prev}.orDefault().listen
		l := byAddr[addr]
		if l == nil {
			return old(network, addr)
		}
		l.asked.Store(asks.Add(1))
		if l.bypass {
			return old(network, addr)
		}
		l.taken.Store(true)
		return l, nil
	}
	return https, plain, "ca.phantom.invalid:14000"
}

// serveCfg loads a config with the two listen addresses and the address of the ACME CA.
// extra holds more env entries.
func serveCfg(t *testing.T, https, plain, ca string, extra ...string) *config.Config {
	env := []string{"CKPT_TOKEN=" + strings.Repeat("t", 32), "PHANTOM_LISTEN_HTTPS=" + https, "PHANTOM_LISTEN_HTTP=" + plain,
		"PHANTOM_ACME_CA=https://" + ca + "/directory"}
	env = append(env, extra...)
	cfg, err := config.Load(writeFile(t, validBody(t)), env)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// tempState returns the start values of cfg with a temporary state directory.
// stateRoot makes the directory. On Linux, it is on a memory filesystem. On
// other systems, it is on the disk. The stop of serve syncs the log and
// the database to disk. On a busy host, one sync can take seconds. The close
// bound of ADR-041 counts wall time. A disk can thus fail the stop of a test
// that is not about the disk. The packages of the store and the log test the
// sync order.
func tempState(t *testing.T, cfg *config.Config) startParams {
	p := paramsOf(cfg)
	p.Root = stateRoot(t)
	return p
}

// running is a serveWith call in a goroutine.
type running struct {
	cancel   context.CancelFunc
	done     chan struct{}
	code     int
	out      *startWriter
	err      syncBuf
	begin    time.Time
	cpu      time.Duration // the CPU time of the process at begin
	pressure pressure      // the io and cpu pressure at begin
	fences   *fenceSet     // the cache fences of the launch
}

// cpuTime is the CPU time (user and system) that this process used so far.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// slow gives the time of the start line and the CPU time of the process, both
// since begin. A low CPU time means that the process did not run for most of
// the time. It waited, for example for a CPU or for the disk. The pressure
// shows the kind of wait that the kernel counted.
// Call it after the start line.
func (r *running) slow() string {
	cpu := fmt.Sprintf(", process CPU time %v since begin", cpuTime()-r.cpu)
	return r.pressure.startNote(r.out.at.Sub(r.begin), cpu)
}

// launchServe runs serveWith until the test ends, and restores the standard log output at the end.
// After a timeout in the cleanup, serve and its sockets stay in the process.
// Later results in the same process are not reliable.
func launchServe(t *testing.T, cfg *config.Config, p startParams, d startDeps) *running {
	return launchContent(t, cfg, content{}, p, d)
}

// launchContent is launchServe with the parsed values c.
func launchContent(t *testing.T, cfg *config.Config, c content, p startParams, d startDeps) *running {
	oldLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(oldLog) })
	// Before the wait for serve below, so the fence closes after it. Before the
	// copy of the seams, so the copy has the fence.
	fences := fenceCache(t)
	sm := *seamsOf(t)
	ctx, cancel := context.WithCancel(t.Context())
	// The read is before begin on purpose, so the window has only serve.
	atBegin := readPressure()
	r := &running{cancel: cancel, done: make(chan struct{}), out: newStartWriter(), begin: time.Now(), cpu: cpuTime(), pressure: atBegin, fences: fences}
	go func() {
		r.code = serveWith(ctx, serveArgs{seams: sm, stop: cancel, cfg: cfg, c: c, p: p, d: d, stdout: r.out, stderr: &r.err})
		close(r.done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(sigtermWait):
			t.Errorf("serve did not return %v after the cancel at the end of the test", sigtermWait)
		}
	})
	return r
}

// launchViaServe runs the real serve function with c until the test ends.
// The serveSetup seam gives it p and realDeps. The waitStop seam holds serve
// until r.cancel runs, so the test needs no signal.
// The function setup runs in the serveSetup seam, after serve set its
// signal handlers. It can be nil. It gives the seams of t to serveOn.
func launchViaServe(t *testing.T, cfg *config.Config, c content, p startParams, setup func()) *running {
	oldLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(oldLog) })
	// Before the wait for serve below, so the fence closes after it. Before the
	// copy of the seams, so the copy has the fence.
	fences := fenceCache(t)
	sm := *seamsOf(t)
	sm.serveSetup = func(startParams) (startParams, startDeps) {
		if setup != nil {
			setup()
		}
		return p, realDeps
	}
	hold := make(chan struct{})
	sm.waitStop = func(context.Context) { <-hold }
	// The read is before begin on purpose, so the window has only serve.
	atBegin := readPressure()
	r := &running{cancel: sync.OnceFunc(func() { close(hold) }), done: make(chan struct{}), out: newStartWriter(), begin: time.Now(), cpu: cpuTime(), pressure: atBegin, fences: fences}
	go func() { r.code = serveOn(sm, cfg, c, r.out, &r.err); close(r.done) }()
	t.Cleanup(func() {
		r.cancel()
		select {
		case <-r.done:
		case <-time.After(sigtermWait):
			t.Errorf("serve did not return %v after the cancel at the end of the test", sigtermWait)
		}
	})
	return r
}

// captureServer wraps the newServer seam of t.
// The returned function gives the server that serveWith made.
func captureServer(t *testing.T) func() *listener.Server {
	var srv *listener.Server
	sm := seamsOf(t)
	prev := sm.newServer
	sm.newServer = func(c listener.Config, h http.Handler) (*listener.Server, error) {
		s, err := seams{newServer: prev}.orDefault().newServer(c, h)
		srv = s
		return s, err
	}
	return func() *listener.Server { return srv }
}

// awaitErrorLines waits until the server error log counts at least n lines. It waits for a value on the line
// channel of the server. One value can stand for more than one line, so it reads the count again after each value.
// It has no deadline of its own. It fails when serve ends. If the server never writes the line, the wait
// ends at the go test timeout.
func (r *running) awaitErrorLines(t *testing.T, srv *listener.Server, n uint64) {
	t.Helper()
	sig := srv.ErrorLineSignal()
	for srv.ErrorLines() < n {
		select {
		case <-sig:
		case <-r.done:
			t.Fatalf("serve ended with exit %d when the error log had %d lines, want %d; stderr %q", r.code, srv.ErrorLines(), n, r.err.String())
		}
	}
}

// closedAtReturn sets the served seam of t.
// The returned function gives, for each serve call that
// returned, whether the queue *q was closed then. A nil *q (no writer started) counts as not closed.
func closedAtReturn(t *testing.T, q **event.Queue) func() []bool {
	var mu sync.Mutex
	var closed []bool
	seamsOf(t).served = func() { mu.Lock(); closed = append(closed, *q != nil && (*q).Closed()); mu.Unlock() }
	return func() []bool { mu.Lock(); defer mu.Unlock(); return slices.Clone(closed) }
}

// waitStarted waits until serve has written the start line, or has ended.
func (r *running) waitStarted(t *testing.T) {
	t.Helper()
	r.startWait().until(t, r.out.started, true)
}

// startWait is the wait of the test for the start line of this serve call.
func (r *running) startWait() startWait {
	return startWait{
		who:   "serve",
		out:   r.out,
		ended: r.done,
		info:  func() string { return fmt.Sprintf("exit %d; stderr %q", r.code, r.err.String()) },

		stderr: r.err.String,
	}
}

// TestTS16_BindConflict checks a socket in use on listen.https and on listen.http. Each case gives exit 1,
// one fixed line, no open of the log or the store, no file in the state directory, and every listener that
// serve took is closed.
// The blocked address stays with a test listener that the listen seam does not give. So serve binds it with
// the real listen and fails. The other address is a test listener that the seam gives.
// Serve runs in a goroutine. If it binds the blocked address, the test fails at the start line.
func TestTS16_BindConflict(t *testing.T) {
	for _, key := range []string{"listen.https", "listen.http"} {
		t.Run(key, func(t *testing.T) {
			https, plain, ca := openListeners(t)
			blocker, other := https, plain
			if key == "listen.http" {
				blocker, other = plain, https
			}
			blocker.bypass = true
			cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
			p := tempState(t, cfg)
			var o opens
			r := launchServe(t, cfg, p, o.deps())
			select {
			case <-time.After(startLineWait):
				t.Fatalf("serve neither ended nor wrote the start line in %v; stdout %q; stderr %q", startLineWait, r.out.String(), r.err.String())
			case <-r.done:
			case <-r.out.started:
				// serve wrote the start line. Stop it, then read the exit code.
				r.cancel()
				select {
				case <-r.done:
				case <-time.After(sigtermWait):
					t.Fatalf("serve did not return %v after the cancel", sigtermWait)
				}
			}
			if r.out.hasStarted() {
				t.Fatalf("serve bound the blocked address %s and wrote the start line; exit %d; stderr %q", blocker.Addr(), r.code, r.err.String())
			}
			if r.code != 1 {
				t.Errorf("exit code = %d, want 1", r.code)
			}
			if want := "phantom: cannot bind " + key + "\n"; r.err.String() != want || r.out.String() != "" {
				t.Errorf("stderr %q, stdout %q; want %q and nothing", r.err.String(), r.out.String(), want)
			}
			if o.log != 0 || o.store != 0 || o.migrate != 0 {
				t.Errorf("opens: log %d, store %d, migrate %d; want 0", o.log, o.store, o.migrate)
			}
			if files, _ := os.ReadDir(p.Root); len(files) != 0 {
				t.Errorf("the state directory has %d entries, want none", len(files))
			}
			// The other listener is taken, and then closed, only if serve asked for its address before the blocked one.
			tookOther := other.asked.Load() != 0 && other.asked.Load() < blocker.asked.Load()
			if other.taken.Load() != tookOther || other.closed.Load() != tookOther {
				t.Errorf("the other listener: taken %v, closed %v; want both %v", other.taken.Load(), other.closed.Load(), tookOther)
			}
		})
	}
}

// freePorts returns two different TCP ports that no socket holds now.
// It holds both listeners while it takes the ports.
// Another process can take a port before the caller binds it.
func freePorts(t *testing.T) (int, int) {
	t.Helper()
	var ports [2]int
	for i := range ports {
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ports[i] = ln.Addr().(*net.TCPAddr).Port
	}
	return ports[0], ports[1]
}

// listenSockets returns the local port of each TCP socket that this
// process holds in the LISTEN state, by inode. It reads /proc/net/tcp
// and /proc/net/tcp6. It keeps the entries of the socket files of the
// process.
func listenSockets(t *testing.T) map[string]int {
	t.Helper()
	own := map[string]bool{}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if link, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil {
			if inode, ok := strings.CutPrefix(link, "socket:["); ok {
				own[strings.TrimSuffix(inode, "]")] = true
			}
		}
	}
	socks := map[string]int{}
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) && name == "/proc/net/tcp6" {
			continue // a system with no IPv6
		}
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(data)) {
			f := strings.Fields(line)
			// State 0A is LISTEN.
			if len(f) < 10 || f[3] != "0A" || !own[f[9]] {
				continue
			}
			_, hexPort, _ := strings.Cut(f[1], ":")
			port, err := strconv.ParseUint(hexPort, 16, 16)
			if err != nil {
				t.Fatalf("%s: local address %q: %v", name, f[1], err)
			}
			socks[f[9]] = int(port)
		}
	}
	return socks
}

// TestTS16_SolverHost checks the host of the ACME solver for each form of the
// bound address. A zone stays in the host. A real bind with a zone needs a
// link-local address, so the test builds the addresses (T-S-16).
func TestTS16_SolverHost(t *testing.T) {
	for _, c := range []struct {
		name string
		addr *net.TCPAddr
		want string
	}{
		{"0.0.0.0", &net.TCPAddr{IP: net.ParseIP("0.0.0.0")}, ""},
		{"::", &net.TCPAddr{IP: net.ParseIP("::")}, ""},
		{"127.0.0.1", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, "127.0.0.1"},
		{"::1", &net.TCPAddr{IP: net.ParseIP("::1")}, "::1"},
		{"::ffff:127.0.0.1", &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1")}, "127.0.0.1"},
		{"::ffff:0.0.0.0", &net.TCPAddr{IP: net.ParseIP("::ffff:0.0.0.0")}, ""},
		{"fe80::1%eth0", &net.TCPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0"}, "fe80::1%eth0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := solverHost(c.addr); got != c.want {
				t.Errorf("solverHost(%v) = %q, want %q", c.addr, got, c.want)
			}
		})
	}
}

// TestTS16_WildcardListen starts serve with listen.https on 0.0.0.0,
// on [::], on 127.0.0.1, and on the empty host. After the start line,
// the process has exactly two new LISTEN sockets: the two decoy sockets.
// The test seeds a cached certificate, so no challenge runs. An
// unspecified IP gives the empty Host to the client, so the solver
// address is ":port". A bind on the solver address fails with "address
// already in use", because the decoy socket holds the port. The test
// checks the other parameters that serve gives to the client.
// The test needs /proc/net/tcp. It skips without it.
func TestTS16_WildcardListen(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("there is no /proc/net/tcp: the test reads the LISTEN sockets from it")
	}
	for _, c := range []struct{ name, host, wantHost string }{
		{"0.0.0.0", "0.0.0.0", ""},
		{"[::]", "[::]", ""},
		{"127.0.0.1", "127.0.0.1", "127.0.0.1"},
		{"no host", "", ""},
		{"[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]", "127.0.0.1"},
		{"[::ffff:0.0.0.0]", "[::ffff:0.0.0.0]", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The test uses only the CA address. Serve binds the others
			// with the real listen.
			_, _, ca := openListeners(t)
			httpsPort, httpPort := freePorts(t)
			https := c.host + ":" + strconv.Itoa(httpsPort)
			cfg := serveCfg(t, https, "127.0.0.1:"+strconv.Itoa(httpPort), ca)
			p := tempState(t, cfg)
			caURL, _ := cfg.Get("acme.ca")
			// With a cached certificate the client makes no order.
			seedCache(t, p, caURL.Str)
			var got listener.ACMEParams
			sm := seamsOf(t)
			prevNew := sm.newACME
			sm.newACME = func(ap listener.ACMEParams) (*listener.ACME, error) {
				got = ap
				return seams{newACME: prevNew}.orDefault().newACME(ap)
			}
			before := listenSockets(t)
			r := launchServe(t, cfg, p, realDeps)
			r.waitStarted(t)
			var fresh []int
			for inode, port := range listenSockets(t) {
				if _, old := before[inode]; !old {
					fresh = append(fresh, port)
				}
			}
			slices.Sort(fresh)
			want := []int{httpsPort, httpPort}
			slices.Sort(want)
			if !slices.Equal(fresh, want) {
				t.Errorf("new LISTEN ports %v, want exactly %v (the two decoy sockets)", fresh, want)
			}
			if got.Host != c.wantHost {
				t.Errorf("Host given to NewACME = %q, want %q", got.Host, c.wantHost)
			}
			if got.Port != httpsPort {
				t.Errorf("Port given to NewACME = %d, want %d", got.Port, httpsPort)
			}
			if wantNames := []string{decoyName}; !slices.Equal(got.Names, wantNames) {
				t.Errorf("Names given to NewACME = %q, want %q", got.Names, wantNames)
			}
			if want := config.CADirectory(caURL.Str); got.CA != want {
				t.Errorf("CA given to NewACME = %q, want %q", got.CA, want)
			}
			if email, _ := cfg.Get("acme.email"); got.Email != email.Str {
				t.Errorf("Email given to NewACME = %q, want %q", got.Email, email.Str)
			}
			if got.Storage == nil {
				t.Error("Storage given to NewACME is nil")
			}
			if got.Logger == nil {
				t.Error("Logger given to NewACME is nil")
			}
			solver := net.JoinHostPort(got.Host, strconv.Itoa(got.Port))
			if ln, err := net.Listen("tcp", solver); err == nil {
				ln.Close()
				t.Errorf("a bind on the solver address %q worked, want an error", solver)
			} else if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), "address already in use") {
				t.Errorf("a bind on the solver address %q: %v; want address already in use", solver, err)
			}
		})
	}
}

// depsWithQueue returns the real parts of the store start. When the writer starts, it sets *q to the queue.
func depsWithQueue(q **event.Queue) startDeps {
	d := realDeps
	d.newWriter = func(db *sql.DB, qq *event.Queue, bp bool, lg *slog.Logger, rec store.Recovery, dk *session.DayKey) *store.Writer {
		*q = qq
		return realDeps.newWriter(db, qq, bp, lg, rec, dk)
	}
	return d
}

// holdServed is the time that TestTI03_StartAndStopOrder holds one
// serve call.
const holdServed = 300 * time.Millisecond

// netWait is the deadline of a dial or a request that a test makes to
// the local sensor.
const netWait = 5 * time.Second

// TestTI03_StartAndStopOrder checks that the store and the certificate client start after serve holds the two test
// listeners. It checks that serve holds them while the sensor runs.
// After the context ends, the client stops and the queue closes after both serve calls returned (NFR-05).
// The test holds one serve call. A stop of the client before that call
// returns frees the call. The count in the event of the stop shows it.
func TestTI03_StartAndStopOrder(t *testing.T) {
	https, plain, ca := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
	var mu sync.Mutex
	var events []string
	note := func(s string) { mu.Lock(); events = append(events, s); mu.Unlock() }
	bound := func() bool { return https.isBound() && plain.isBound() }
	var q *event.Queue
	d := depsWithQueue(&q)
	d.openLog = func(r *os.Root, dir string, report func()) (*tlog.Log, error) {
		note(fmt.Sprint("store bound=", bound()))
		return realDeps.openLog(r, dir, report)
	}
	sm := seamsOf(t)
	sm.startACME = func(ctx context.Context, a *listener.ACME) error {
		note(fmt.Sprint("acme bound=", bound()))
		return a.Start(ctx)
	}
	returned := 0
	stopSeen := make(chan struct{})
	markStop := sync.OnceFunc(func() { close(stopSeen) })
	var holdOne sync.Once
	sm.served = func() {
		// The first serve call to return waits here until stopACME
		// runs, or until holdServed ends. With the correct order,
		// serveWith calls stopACME only after this call returns, so
		// the time ends the wait.
		// If stopACME runs before both serve calls returned, it
		// frees this call. Then the count in its event is below 2.
		holdOne.Do(func() {
			select {
			case <-stopSeen:
			case <-time.After(holdServed):
			}
		})
		mu.Lock()
		returned++
		mu.Unlock()
		note(fmt.Sprint("served closed=", q.Closed()))
	}
	sm.stopACME = func(a *listener.ACME) {
		mu.Lock()
		n := returned
		mu.Unlock()
		note(fmt.Sprint("acme stop after serve calls=", n))
		markStop()
		a.Stop()
	}
	r := launchServe(t, cfg, tempState(t, cfg), d)
	r.waitStarted(t)
	if !bound() {
		t.Error("serve does not hold a test listener while the sensor runs")
	}
	r.cancel()
	<-r.done
	want := []string{"store bound=true", "acme bound=true", "served closed=false", "served closed=false", "acme stop after serve calls=2"}
	if !reflect.DeepEqual(events, want) {
		t.Errorf("events = %q, want %q", events, want)
	}
	if r.code != 0 || !q.Closed() || !https.closed.Load() || !plain.closed.Load() {
		t.Errorf("exit %d, queue closed %v, listeners closed %v %v; want 0, true, true true", r.code, q.Closed(), https.closed.Load(), plain.closed.Load())
	}
}

// seedCache writes a self-signed certificate of decoyName into the cache below p, where the client of the CA ca
// looks for it, and returns its DER bytes.
func seedCache(t *testing.T, p startParams, ca string) []byte {
	t.Helper()
	return seedCacheFor(t, p, ca, decoyName)
}

// seedCacheFor is seedCache for the name name.
func seedCacheFor(t *testing.T, p startParams, ca, name string) []byte {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(p.Root)
	ok(err)
	defer root.Close()
	cache, err := listener.Open(root, p.CacheDir)
	ok(err)
	defer cache.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ok(err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	ok(err)
	issuer := (&certmagic.ACMEIssuer{CA: ca}).IssuerKey()
	for k, v := range map[string][]byte{
		certmagic.StorageKeys.SiteCert(issuer, name):       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		certmagic.StorageKeys.SitePrivateKey(issuer, name): pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		certmagic.StorageKeys.SiteMeta(issuer, name):       []byte(`{"sans":["` + name + `"]}`),
	} {
		ok(cache.Store(t.Context(), k, v))
	}
	return der
}

// coldHandshake makes one TLS handshake for decoyName at https. It checks that the handshake ends at most 2 s
// after begin and gives the certificate der. The caller closes the connection.
// When the check fails, the message has the text of slow.
func coldHandshake(t *testing.T, https string, begin time.Time, der []byte, stderr *syncBuf, slow func() string) *tls.Conn {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", https, &tls.Config{ServerName: decoyName, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("handshake: %v; stderr %q", err, stderr.String())
	}
	if d := time.Since(begin); d > 2*time.Second {
		t.Errorf("handshake after %v, want at most 2s%s", d, slow())
	}
	if !bytes.Equal(conn.ConnectionState().PeerCertificates[0].Raw, der) {
		t.Error("the handshake did not give the cached certificate")
	}
	return conn
}

// TestTI03_ColdStart starts serve with a cached certificate and a CA that no one answers. It checks that a TLS
// handshake with the cached certificate works at most 2 s after the start (NFR-05).
// It runs serveWith in the test process, not the built binary. It logs the number of goroutines after the start.
func TestTI03_ColdStart(t *testing.T) {
	https, plain, caAddr := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), caAddr)
	p := tempState(t, cfg)
	ca, _ := cfg.Get("acme.ca")
	der := seedCache(t, p, ca.Str)
	before := runtime.NumGoroutine()
	var warns atomic.Int32
	seamsOf(t).warnCerts = func(s *listener.CertSource, ctx context.Context, lg *slog.Logger) {
		warns.Add(1)
		seams{}.orDefault().warnCerts(s, ctx, lg)
	}
	r := launchServe(t, cfg, p, realDeps)
	// The wait comes first, so an early end of serve shows as "ended before the start line", not as a handshake error.
	r.waitStarted(t)
	defer wantPressure(t, r)
	// With no static entry, serveWith does not call WarnExpiry.
	// It writes the start line after that point.
	if n := warns.Load(); n != 0 {
		t.Errorf("WarnExpiry called %d times with no static entry, want 0", n)
	}
	defer coldHandshake(t, https.Addr().String(), r.begin, der, &r.err, r.slow).Close()
	t.Logf("goroutines: %d before the start, %d after it", before, runtime.NumGoroutine())
}

// TestTS17_FailedHandshakeLogsNothing makes a failed handshake for a name that is not configured, and one with
// bytes that are no TLS. It checks that both write nothing to stderr, and that the line count of the server error log rises (SEC-22).
// A line of the standard log after the start does not change that count.
// It does not reach the earlier writer or stderr.
func TestTS17_FailedHandshakeLogsNothing(t *testing.T) {
	server := captureServer(t)
	oldLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(oldLog) })
	var captured syncBuf
	log.SetOutput(&captured)
	httpsLn, plain, caAddr := openListeners(t)
	https := httpsLn.Addr().String()
	cfg := serveCfg(t, https, plain.Addr().String(), caAddr)
	p := tempState(t, cfg)
	ca, _ := cfg.Get("acme.ca")
	seedCache(t, p, ca.Str) // With a cached certificate the client starts no order, so it writes no line.
	r := launchServe(t, cfg, p, realDeps)
	r.waitStarted(t)
	srv := server()
	lines, errBefore := srv.ErrorLines(), r.err.String()
	if lines != 0 {
		t.Fatalf("%d error lines after the start, want 0", lines)
	}
	log.Print("a line of the standard log")
	if n := srv.ErrorLines(); n != lines {
		t.Errorf("a standard log line changed the error line count from %d to %d", lines, n)
	}
	// The timeout covers the TLS handshake too.
	dialer := &net.Dialer{Timeout: netWait}
	if _, err := tls.DialWithDialer(dialer, "tcp", https, &tls.Config{ServerName: "other.example.com", InsecureSkipVerify: true}); err == nil {
		t.Error("a handshake for a name that is not configured worked")
	}
	r.awaitErrorLines(t, srv, lines+1)
	if n := srv.ErrorLines(); n != lines+1 {
		t.Errorf("error lines %d after the handshake for an unknown name, want %d", n, lines+1)
	}
	raw, err := dialer.Dial("tcp", https)
	if err != nil {
		t.Fatalf("dial with bytes that are no TLS: %v", err)
	}
	raw.SetDeadline(time.Now().Add(netWait))
	raw.Write([]byte("garbage that is no TLS\r\n\r\n"))
	raw.Close()
	r.awaitErrorLines(t, srv, lines+2)
	if captured.String() != "" || r.err.String() != errBefore {
		t.Errorf("standard log %q; stderr %q", captured.String(), r.err.String())
	}
	if n := srv.ErrorLines(); n != lines+2 {
		t.Errorf("error lines %d after two failed handshakes, want %d", n, lines+2)
	}
}

// TestTS17_StdLogSetBeforeClient makes the certificate client write one line
// with the standard log package when serve makes it. The test checks that the
// writer is io.Discard at that call. It checks the same after the start, at
// the client stop, and after serve returns. It checks the same at each of the
// two calls that run after a listener returns. The earlier writer must get none
// of the lines that the test writes at these points (SEC-22).
func TestTS17_StdLogSetBeforeClient(t *testing.T) {
	const line = "a line of the client before its start"
	oldLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(oldLog) })
	var captured syncBuf
	log.SetOutput(&captured)
	var made atomic.Int32
	var discardAtMake atomic.Bool
	seamsOf(t).newACME = func(ap listener.ACMEParams) (*listener.ACME, error) {
		made.Add(1)
		discardAtMake.Store(log.Writer() == io.Discard)
		log.Print(line)
		return seams{}.orDefault().newACME(ap)
	}
	var stops atomic.Int32
	var discardAtStop atomic.Bool
	seamsOf(t).stopACME = func(a *listener.ACME) {
		stops.Add(1)
		discardAtStop.Store(log.Writer() == io.Discard)
		seams{}.orDefault().stopACME(a)
	}
	var servedCalls, servedNotDiscard atomic.Int32
	seamsOf(t).served = func() {
		servedCalls.Add(1)
		if log.Writer() != io.Discard {
			servedNotDiscard.Add(1)
		}
		log.Print("a line after a listener returned")
		seams{}.orDefault().served()
	}
	https, plain, caAddr := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), caAddr)
	p := tempState(t, cfg)
	ca, _ := cfg.Get("acme.ca")
	seedCache(t, p, ca.Str)
	r := launchServe(t, cfg, p, realDeps)
	r.waitStarted(t)
	if n := made.Load(); n != 1 {
		t.Fatalf("newACME calls %d, want 1", n)
	}
	if !discardAtMake.Load() {
		t.Error("the standard log writer was not io.Discard when serve made the client")
	}
	if log.Writer() != io.Discard {
		t.Error("the standard log writer is not io.Discard after the start")
	}
	log.Print("a peer 192.0.2.7:4431 line after the start")
	if captured.String() != "" {
		t.Errorf("the earlier writer got %q, want nothing", captured.String())
	}
	r.cancel()
	<-r.done
	if n := stops.Load(); n != 1 {
		t.Fatalf("stopACME calls %d, want 1", n)
	}
	if !discardAtStop.Load() {
		t.Error("the standard log writer was not io.Discard when serve stopped the client")
	}
	if log.Writer() != io.Discard {
		t.Error("the standard log writer is not io.Discard after serve returned")
	}
	if n := servedCalls.Load(); n != 2 {
		t.Errorf("served calls %d, want 2", n)
	}
	if n := servedNotDiscard.Load(); n != 0 {
		t.Errorf("the writer was not io.Discard at %d served calls", n)
	}
	if captured.String() != "" {
		t.Errorf("the earlier writer got %q, want nothing", captured.String())
	}
}

// TestTI03_ListenerFailureExits1 closes the https listener under the server. It checks that the sensor stops in
// order and gives exit 1, so that a supervisor restarts it (C3).
func TestTI03_ListenerFailureExits1(t *testing.T) {
	https, plain, ca := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
	var q *event.Queue
	closed := closedAtReturn(t, &q)
	r := launchServe(t, cfg, tempState(t, cfg), depsWithQueue(&q))
	r.waitStarted(t)
	https.Close() // the https listener, under the server
	<-r.done
	if r.code != 1 || !q.Closed() || !plain.closed.Load() || !reflect.DeepEqual(closed(), []bool{false, false}) {
		t.Errorf("exit %d, queue closed %v, http listener closed %v, closed at return %v; want 1, true, true, [false false]", r.code, q.Closed(), plain.closed.Load(), closed())
	}
}

// TestTI03_OpenFailureKeepsServe breaks the certificate cache, the
// state directory, the make of the client, and the start of the client.
// Each case must write its stderr lines and its start line exactly.
// The redirect on listen.http must answer 308, and a cancel must give
// exit 0 (C3). With no client, a handshake on listen.https must fail
// with the TLS alert "internal error" and count. With a client that did
// not start, the cached certificate serves, and the cancel stops the
// client once.
func TestTI03_OpenFailureKeepsServe(t *testing.T) {
	for _, c := range []struct {
		name, line, startLine string
		// noState: the store start writes its own error line first.
		noState, cached bool
		// newFails: the make of the client fails. Serve calls newACME once.
		newFails bool
		breakIt  func(t *testing.T, p *startParams)
	}{
		{
			name:      "cache is a file",
			line:      "phantom: certificate cache does not open",
			startLine: "phantom: started — bundle not healthy — certificate client did not start",
			breakIt: func(t *testing.T, p *startParams) {
				if err := os.WriteFile(filepath.Join(p.Root, p.CacheDir), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:      "no state directory",
			line:      "phantom: state directory does not open",
			startLine: "phantom: started — store not healthy — bundle not healthy — certificate client did not start",
			noState:   true,
			breakIt:   func(_ *testing.T, p *startParams) { p.Root = filepath.Join(p.Root, "missing") },
		},
		{
			name:      "client make fails",
			line:      "phantom: certificate client does not start",
			startLine: "phantom: started — bundle not healthy — certificate client did not start",
			newFails:  true,
		},
		{
			name:      "client start fails",
			line:      "phantom: certificate client does not start",
			startLine: "phantom: started — bundle not healthy — certificate client start failed",
			cached:    true,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			httpsLn, plainLn, caAddr := openListeners(t)
			https, plain := httpsLn.Addr().String(), plainLn.Addr().String()
			cfg := serveCfg(t, https, plain, caAddr)
			p := tempState(t, cfg)
			if c.breakIt != nil {
				c.breakIt(t, &p)
			}
			var der []byte
			var stops atomic.Int32
			sm := seamsOf(t)
			sm.stopACME = func(a *listener.ACME) { stops.Add(1); a.Stop() }
			var news atomic.Int32
			if c.newFails {
				// The value is not nil. So serve must reset it on the error.
				sm.newACME = func(listener.ACMEParams) (*listener.ACME, error) {
					news.Add(1)
					return &listener.ACME{}, errors.New("test error")
				}
			}
			if c.cached {
				ca, _ := cfg.Get("acme.ca")
				der = seedCache(t, p, ca.Str)
				sm.startACME = func(ctx context.Context, a *listener.ACME) error { a.Start(ctx); return errors.New("test error") }
			}
			server := captureServer(t)
			var q *event.Queue // stays nil when the state directory is missing: no writer starts
			closed := closedAtReturn(t, &q)
			r := launchServe(t, cfg, p, depsWithQueue(&q))
			r.waitStarted(t)
			// The store start writes its own line first: the error with the path, or the checkpoint key line.
			// The bundle load writes its line next: no file, or no store.
			// The test drops the time attribute and the key value.
			want := []string{fmt.Sprintf("level=INFO msg=%q name=%s", "checkpoint signing key made", p.Origin),
				`level=WARN msg="bundle rejected" source=start reason=archive_invalid`, c.line}
			if c.noState {
				want[0] = fmt.Sprintf("level=ERROR msg=%q error=%q", "state directory does not open", "open "+p.Root+": no such file or directory")
				want[1] = `level=ERROR msg="bundle does not load: store is not running"`
			}
			got := strings.Split(strings.TrimSuffix(r.err.String(), "\n"), "\n")
			for i := range got {
				if !strings.HasPrefix(got[i], "phantom:") {
					_, got[i], _ = strings.Cut(got[i], " ")
					got[i], _, _ = strings.Cut(got[i], " vkey=")
				}
			}
			if !slices.Equal(got, want) || r.out.String() != c.startLine+"\n" {
				t.Errorf("stderr lines %q, stdout %q; want %q and %q", got, r.out.String(), want, c.startLine+"\n")
			}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+plain+"/", nil)
			req.Host = decoyName
			hc := &http.Client{Timeout: netWait, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			if resp, err := hc.Do(req); err != nil || resp.StatusCode != http.StatusPermanentRedirect {
				t.Errorf("redirect: %v, %v; want 308", resp, err)
			}
			if c.cached {
				coldHandshake(t, https, r.begin, der, &r.err, r.slow).Close()
			} else {
				srv := server()
				lines := srv.ErrorLines()
				// Without the check for a missing client, the handshake panics and the client sees EOF.
				conn, err := tls.DialWithDialer(&net.Dialer{Timeout: netWait}, "tcp", https, &tls.Config{ServerName: decoyName, InsecureSkipVerify: true})
				if err == nil {
					conn.Close()
					t.Error("a handshake worked with no certificate client")
				} else if alert := "remote error: tls: internal error"; err.Error() != alert {
					t.Errorf("handshake error %q, want the TLS alert %q", err, alert)
				}
				r.awaitErrorLines(t, srv, lines+1)
			}
			r.cancel()
			<-r.done
			if c.newFails && news.Load() != 1 {
				t.Errorf("newACME calls = %d, want 1", news.Load())
			}
			wantStops := int32(0)
			if c.cached {
				wantStops = 1
			}
			if r.code != 0 || !reflect.DeepEqual(closed(), []bool{false, false}) || stops.Load() != wantStops || (!c.noState && (q == nil || !q.Closed())) {
				t.Errorf("exit %d, closed at return %v, client stops %d; want 0, [false false], %d, and a closed queue", r.code, closed(), stops.Load(), wantStops)
			}
		})
	}
}

// TestTU17_ListenerGetsQueueCounters checks that serve gives the listener
// the queue and the counters of that queue. After the queue is closed,
// a dropped event adds one to the counters of the listener.
func TestTU17_ListenerGetsQueueCounters(t *testing.T) {
	https, plain, ca := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
	var got listener.Config
	seamsOf(t).newServer = func(c listener.Config, _ http.Handler) (*listener.Server, error) {
		got = c
		return nil, errors.New("test error")
	}
	var q *event.Queue
	if code := serveWith(t.Context(), serveArgs{seams: *seamsOf(t), stop: func() {}, cfg: cfg, c: content{}, p: tempState(t, cfg), d: depsWithQueue(&q), stdout: io.Discard, stderr: io.Discard}); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if q == nil || got.Queue != q || got.Counters == nil || !q.Closed() {
		t.Fatalf("listener queue %p, queue %p, counters %p, closed %v; want the same queue, counters and a closed queue", got.Queue, q, got.Counters, q != nil && q.Closed())
	}
	e, err := event.NewEvent(nil, event.Input{Kind: event.KindRefused, Reason: event.ReasonBadHello, ClientIP: "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	q.Enqueue(e)
	if counts, _ := got.Counters.Snapshot(); counts[netip.MustParseAddr("192.0.2.7")] != 1 {
		t.Errorf("counters of the listener %v, want one drop for 192.0.2.7", counts)
	}
}

// TestTI03_ServerFailureExits1 makes the decoy server fail to start. It checks exit 1 with a fixed line, both
// listeners closed, the queue closed, the database closed, and no goroutine that serve left running.
// The test compares goroutine IDs right before the call and right after the return. It does not count
// goroutines. The runtime frees an ended goroutine later, and a count can include it.
// The close of a sql.DB cancels its connectionOpener goroutine but does not wait for it. The test skips a
// connectionOpener only when it belongs to the captured store database, and that database is closed with no
// open connection. Any other connectionOpener fails the test.
// The test also skips the other goroutines of database/sql, for example of a
// sql.Tx or sql.Rows. It does this only when openersOK is true: every
// connectionOpener passed the check. It also skips the goroutines of the
// runtime, for example the finalizer goroutine and the cleanup goroutines. A
// file or root open adds a cleanup, and that can start a cleanup goroutine.
// Limit: the test does not find a leaked sql.Tx or sql.Rows of a second
// database that serve closes. Every other new goroutine fails the test.
func TestTI03_ServerFailureExits1(t *testing.T) {
	https, plain, ca := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
	seamsOf(t).newServer = func(listener.Config, http.Handler) (*listener.Server, error) { return nil, errors.New("test error") }
	var q *event.Queue
	var db *sql.DB
	p, d := tempState(t, cfg), depsWithDB(depsWithQueue(&q), &db)
	var stdout, stderr strings.Builder
	before := goroutineBlocks()
	code := serveWith(t.Context(), serveArgs{seams: *seamsOf(t), stop: func() {}, cfg: cfg, c: content{}, p: p, d: d, stdout: &stdout, stderr: &stderr})
	after := goroutineBlocks()
	if code != 1 || !strings.Contains(stderr.String(), "phantom: decoy listener does not start\n") || stdout.Len() != 0 {
		t.Errorf("exit %d, stderr %q, stdout %q; want 1, the fixed line and no stdout", code, stderr.String(), stdout.String())
	}
	if !q.Closed() || !https.closed.Load() || !plain.closed.Load() {
		t.Errorf("queue closed %v, listeners closed %v %v; want true, true true", q.Closed(), https.closed.Load(), plain.closed.Load())
	}
	closedDB := "" // the pointer text of db, when db passed the closed check
	if db == nil {
		t.Error("serve did not start the writer, so the test has no database to check")
	} else if err := db.Ping(); err == nil || err.Error() != "sql: database is closed" {
		t.Errorf("database ping after serve returned: %v; want %q", err, "sql: database is closed")
	} else if st := db.Stats(); st.OpenConnections != 0 || st.InUse != 0 {
		t.Errorf("database connections after serve returned: %d open, %d in use; want 0 and 0", st.OpenConnections, st.InUse)
	} else {
		closedDB = fmt.Sprintf("%p", db)
	}
	var fresh []int
	for id := range after {
		if _, old := before[id]; !old {
			fresh = append(fresh, id)
		}
	}
	slices.Sort(fresh)
	// openers holds the database address of each new connectionOpener.
	openers := map[int]string{}
	for _, id := range fresh {
		if arg, ok := openerDB(after[id]); ok {
			openers[id] = arg
		}
	}
	openersOK := true
	for _, id := range fresh {
		arg, ok := openers[id]
		switch {
		case !ok:
		case closedDB == "":
			openersOK = false
			t.Errorf("goroutine %d is the connectionOpener of database %s, but no database passed the closed check:\n%s",
				id, arg, after[id])
		case arg != closedDB:
			openersOK = false
			t.Errorf("goroutine %d is the connectionOpener of database %s, not of the closed database %s:\n%s", id, arg, closedDB, after[id])
		}
	}
	for _, id := range fresh {
		block := after[id]
		if _, ok := openers[id]; ok {
			continue // checked above
		}
		if (openersOK && strings.Contains(block, "\ncreated by database/sql.")) || runtimeGoroutine(block) || endedGoroutine(block) {
			continue
		}
		t.Errorf("goroutine %d started in serve and is still running after serve returned:\n%s", id, block)
	}
}

// runtimeGoroutine reports whether a stack block is a goroutine of the
// runtime. Either the runtime started it, or it is a cleanup goroutine.
// The cleanup goroutine has no "created by" line.
func runtimeGoroutine(block string) bool {
	return strings.Contains(block, "\ncreated by runtime.") || strings.Contains(block, "\nruntime.runCleanups(")
}

// endedGoroutine reports whether a stack block is a goroutine that has ended
// its function. Its first frame is runtime.goexit1. A goroutine of wg.Go in
// this state has called Done already. So serve can return before the runtime
// removes it. A goexit
// frame later in the block is a goroutine that still runs: it is no match.
func endedGoroutine(block string) bool {
	_, rest, _ := strings.Cut(block, "\n")
	return strings.HasPrefix(rest, "runtime.goexit1(")
}

// TestTI03_SeamsDefault checks that a nil field of seams gives a default step
// and that a field that is set stays. Each field of the zero value gets a step.
func TestTI03_SeamsDefault(t *testing.T) {
	got := reflect.ValueOf(seams{}.orDefault())
	for i := range got.NumField() {
		if got.Field(i).IsNil() {
			t.Errorf("field %s of the default seams is nil", got.Type().Field(i).Name)
		}
	}
	var served int
	sm := seams{served: func() { served++ }}.orDefault()
	sm.served()
	if served != 1 {
		t.Errorf("the set served step ran %d times, want 1", served)
	}
}

func TestTI03_EndedGoroutine(t *testing.T) {
	for _, c := range []struct {
		name, block string
		want        bool
	}{
		{"ended in goexit1", "goroutine 19688 [runnable]:\nruntime.goexit1()\n\t/usr/local/go/src/runtime/proc.go:4490 +0xe0\nruntime.goexit({})\n\t/usr/local/go/src/runtime/asm_arm64.s:1040 +0x8\ncreated by sync.(*WaitGroup).Go in goroutine 19683\n\t/usr/local/go/src/sync/waitgroup.go:1 +0x1", true},
		{"running with goexit later", "goroutine 31 [select]:\nmain.serveWith.func3()\n\t/src/cmd/phantom/listen.go:1 +0x1\nruntime.goexit1()\n\t/usr/local/go/src/runtime/proc.go:4490 +0xe0\ncreated by sync.(*WaitGroup).Go in goroutine 9\n\t/usr/local/go/src/sync/waitgroup.go:1 +0x1", false},
		{"leak of serve", "goroutine 30 [select]:\nruntime.gopark()\n\t/usr/local/go/src/runtime/proc.go:1 +0x1\nmain.leak()\n\t/src/cmd/phantom/listen.go:1 +0x1\ncreated by main.serveWith in goroutine 9\n\t/src/cmd/phantom/listen.go:2 +0x1", false},
	} {
		if got := endedGoroutine(c.block); got != c.want {
			t.Errorf("%s: endedGoroutine = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestTI03_RuntimeGoroutine(t *testing.T) {
	for _, c := range []struct {
		name, block string
		want        bool
	}{
		{"cleanup goroutine", "goroutine 20 [runnable]:\nruntime.runCleanups()\n\t/usr/local/go/src/runtime/mcleanup.go:745 +0x154", true},
		{"cleanup function running", "goroutine 21 [running]:\nos.(*file).close(0x0)\n\t/usr/local/go/src/os/file_unix.go:1 +0x1\nruntime.runCleanups()\n\t/usr/local/go/src/runtime/mcleanup.go:745 +0x154", true},
		{"started by the runtime", "goroutine 5 [sleep]:\nruntime.gopark()\n\t/usr/local/go/src/runtime/proc.go:1 +0x1\ncreated by runtime.gcenable in goroutine 1\n\t/usr/local/go/src/runtime/mgc.go:1 +0x1", true},
		{"leak of serve", "goroutine 30 [select]:\nruntime.gopark()\n\t/usr/local/go/src/runtime/proc.go:1 +0x1\nmain.leak()\n\t/src/cmd/phantom/listen.go:1 +0x1\ncreated by main.serveWith in goroutine 9\n\t/src/cmd/phantom/listen.go:2 +0x1", false},
	} {
		if got := runtimeGoroutine(c.block); got != c.want {
			t.Errorf("%s: runtimeGoroutine = %v, want %v", c.name, got, c.want)
		}
	}
}

// openerDB reports whether a frame of a stack block is
// (*sql.DB).connectionOpener. If so, it returns the text of the first
// argument, the address of the database, as the dump prints it.
func openerDB(block string) (string, bool) {
	for line := range strings.SplitSeq(block, "\n") {
		args, ok := strings.CutPrefix(line, "database/sql.(*DB).connectionOpener(")
		if !ok {
			continue
		}
		if i := strings.IndexAny(args, ",)"); i >= 0 {
			args = args[:i]
		}
		return strings.TrimSuffix(args, "?"), true
	}
	return "", false
}

// depsWithDB wraps the newWriter of d. When the writer starts, it sets *db to the database of the store.
func depsWithDB(d startDeps, db **sql.DB) startDeps {
	next := d.newWriter
	d.newWriter = func(x *sql.DB, qq *event.Queue, bp bool, lg *slog.Logger, rec store.Recovery, dk *session.DayKey) *store.Writer {
		*db = x
		return next(x, qq, bp, lg, rec, dk)
	}
	return d
}

// goroutineBlocks returns the stack block of each goroutine that runs now, by goroutine ID.
func goroutineBlocks() map[int]string {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	blocks := map[int]string{}
	for _, block := range strings.Split(string(buf), "\n\n") {
		var id int
		if _, err := fmt.Sscanf(block, "goroutine %d [", &id); err == nil {
			blocks[id] = block
		}
	}
	return blocks
}

// TestTI03_SigtermStopsServe sends SIGTERM to the real serve function. It checks that serve returns 0, and that
// the queue closes after both serve calls returned (NFR-05).
// The test registers its own SIGTERM handler before it starts serve, and keeps it to the end. So a SIGTERM never
// gets the default action in the test process, also when a failed serve call removes the handler of serve before
// the signal. The test wraps the waitStop seam. The wrapper tells the test that serve waits for the stop, and then
// it holds serve until the test has sent SIGTERM. A serve that ends without the wait fails the test.
// The test sends one SIGTERM only. The cleanup sends one if the body did not.
func TestTI03_SigtermStopsServe(t *testing.T) {
	https, plain, ca := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(sig) })
	var q *event.Queue
	d, p := depsWithQueue(&q), tempState(t, cfg)
	oldLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(oldLog) })
	fenceCache(t) // before the cleanup of serve below, so it runs after it
	closed := closedAtReturn(t, &q)
	waiting, sent := make(chan struct{}), make(chan struct{})
	// release frees serve from the wrapper of waitStop.
	release := sync.OnceFunc(func() { close(sent) })
	sm := *seamsOf(t)
	sm.serveSetup = func(startParams) (startParams, startDeps) { return p, d }
	sm.waitStop = func(ctx context.Context) {
		close(waiting)
		<-sent
		seams{}.orDefault().waitStop(ctx)
	}
	r := &running{done: make(chan struct{}), out: newStartWriter()}
	go func() { r.code = serveOn(sm, cfg, content{}, r.out, &r.err); close(r.done) }()
	// sendSigterm sends one SIGTERM and waits until sig gets it.
	// A SIGTERM that comes after signal.Stop ends the process.
	// Thus the test waits for each delivery before it continues.
	// sigSent tells the cleanup that the test sent the signal.
	// sendSigterm empties sig before it sends. Thus the next value
	// on sig is from this signal.
	// late tells the cleanup that a receive timed out. The cleanup then waits
	// once more for the delivery before signal.Stop runs.
	var sigSent, late bool
	sendSigterm := func() error {
		select {
		case <-sig:
		default:
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			return err
		}
		sigSent = true
		select {
		case <-sig:
			return nil
		case <-time.After(sigtermWait):
			late = true
			return fmt.Errorf("the test did not get SIGTERM within %v", sigtermWait)
		}
	}
	// The cleanup ends in bounded time. It frees serve. It sends SIGTERM
	// only if the test body did not, and waits for its delivery.
	// Then it waits for serve to return.
	t.Cleanup(func() {
		release()
		if !sigSent {
			if err := sendSigterm(); err != nil {
				t.Error(err)
			}
		}
		select {
		case <-r.done:
		case <-time.After(sigtermWait):
			t.Errorf("serve did not return %v after the cleanup freed it", sigtermWait)
		}
		if late {
			select {
			case <-sig:
			case <-time.After(sigtermWait):
				t.Errorf("SIGTERM did not arrive in %v more", sigtermWait)
			}
		}
	})
	r.startWait().until(t, waiting, false)
	if err := sendSigterm(); err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case <-r.done:
	case <-time.After(sigtermWait):
		t.Fatalf("serve did not return %v after SIGTERM", sigtermWait)
	}
	if r.code != 0 || !q.Closed() || !reflect.DeepEqual(closed(), []bool{false, false}) {
		t.Errorf("exit %d, queue closed %v, closed at return %v; want 0, true, [false false]", r.code, q.Closed(), closed())
	}
}

// sigtermWait is the time that serve gets to return after SIGTERM
// or a cancel. It is also the time that a signal of the test gets
// for its delivery. It is longer than shutdownTime.
const sigtermWait = shutdownTime + 10*time.Second

// TestTI03_StopWaitsForOpenConnection opens a TLS connection and sends
// a request head that is not complete. Then it cancels serve.
// Serve must wait for the open connection, up to shutdownTime. The test
// checks the first second after the cancel. The servers must stop soon after
// the client closes the connection, before shutdownTime ends. Serve must
// then return with exit 0 (NFR-05).
func TestTI03_StopWaitsForOpenConnection(t *testing.T) {
	https, plain, caAddr := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), caAddr)
	p := tempState(t, cfg)
	ca, _ := cfg.Get("acme.ca")
	seedCache(t, p, ca.Str)
	// serve calls stopACME after the servers stopped,
	// and before the store closes.
	stopped := make(chan time.Time, 1)
	seamsOf(t).stopACME = func(a *listener.ACME) { stopped <- time.Now(); seams{}.orDefault().stopACME(a) }
	r := launchServe(t, cfg, p, realDeps)
	r.waitStarted(t)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", https.Addr().String(), &tls.Config{ServerName: decoyName, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("handshake: %v; stderr %q", err, r.err.String())
	}
	defer conn.Close() // Each path closes the connection, also after a t.Fatal.
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + decoyName + "\r\n")); err != nil {
		t.Fatal(err)
	}
	r.cancel()
	select {
	case <-r.done:
		t.Fatal("serve returned while a connection was open")
	case <-time.After(time.Second):
	}
	conn.Close()
	closed := time.Now()
	select {
	case <-r.done:
	case <-time.After(sigtermWait):
		t.Fatalf("serve did not return %v after the client closed", sigtermWait)
	}
	select {
	case at := <-stopped:
		if d := at.Sub(closed); d >= shutdownTime/2 {
			t.Errorf("the servers stopped %v after the client closed, want less than %v", d, shutdownTime/2)
		}
	default:
		t.Error("serve did not call stopACME")
	}
	if r.code != 0 {
		t.Errorf("exit %d, want 0", r.code)
	}
}

// TestTU23_StopWaitIsBounded sends a request whose handler does not return, so
// the connection is active at the stop. Serve must return at least
// shutdownTime - 1 s and at most shutdownTime + 3 s after the stop. The test
// checks that total bound from the stop to the return of serve. Serve calls
// stopACME after the servers stopped. So the test also checks that the time to
// that call is at least shutdownTime - 1 s. Each failure text gives the phase
// times that it has and the pressure. A stop wait with no limit does not end
// while the handler runs, so it fails the bound.
func TestTU23_StopWaitIsBounded(t *testing.T) {
	stopped := make(chan time.Time, 1)
	sm := seamsOf(t)
	sm.stopACME = func(a *listener.ACME) { stopped <- time.Now(); seams{}.orDefault().stopACME(a) }
	inside, release := make(chan struct{}, 1), make(chan struct{})
	sm.newServer = func(c listener.Config, h http.Handler) (*listener.Server, error) {
		return seams{}.orDefault().newServer(c, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			inside <- struct{}{}
			<-release
		}))
	}
	https, plain, caAddr := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), caAddr)
	p := tempState(t, cfg)
	ca, _ := cfg.Get("acme.ca")
	seedCache(t, p, ca.Str)
	r := launchServe(t, cfg, p, realDeps)
	r.waitStarted(t)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", https.Addr().String(), &tls.Config{ServerName: decoyName, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("handshake: %v; stderr %q", err, r.err.String())
	}
	defer conn.Close()
	defer close(release)
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + decoyName + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inside:
	case <-time.After(netWait):
		t.Fatal("the handler did not run")
	}
	atCancel := readPressure()
	begin := time.Now()
	r.cancel()
	const limit = shutdownTime + 3*time.Second
	select {
	case <-r.done:
	case <-time.After(limit):
		note := fmt.Sprintf("; serve did not call stopACME in %v", limit) + atCancel.note(readPressure())
		select {
		case at := <-stopped:
			note = atCancel.openStopNote(at.Sub(begin), time.Since(at))
		default:
		}
		t.Fatalf("serve did not return %v after the stop%s", limit, note)
	}
	done := time.Now()
	select {
	case at := <-stopped:
		toACME := at.Sub(begin)
		note := atCancel.stopNote(toACME, done.Sub(at))
		t.Log(strings.TrimPrefix(note, "; "))
		if toACME < shutdownTime-time.Second {
			t.Errorf("serve stopped the servers %v after the stop, want about %v: it did not wait for the connection%s", toACME, shutdownTime, note)
		}
	default:
		t.Errorf("serve did not call stopACME; stop to the return %v%s", done.Sub(begin), atCancel.note(readPressure()))
	}
}

// TestTI03_ColdStartBinary builds the binary and starts it with a cached certificate in /var/lib/phantom and a CA
// that no one answers. A TLS handshake with the cached certificate must work at most 2 s after the process start.
// SIGTERM must end the process with exit 0 (NFR-05). The test needs root, because /var/lib/phantom is the state directory.
func TestTI03_ColdStartBinary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the test must run as root to make the state directory")
	}
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Skip("the state directory exists already, or cannot be made")
	}
	t.Cleanup(func() { os.RemoveAll(stateDir) })
	bin := filepath.Join(t.TempDir(), "phantom")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	// The child is a separate process and binds the https and http addresses itself. A separate process cannot
	// take a test listener. So the test frees these two listeners, and the window between the close and the bind
	// of the child stays. The CA name is below .invalid (see openListeners).
	httpsLn, plainLn, caAddr := openListeners(t)
	https, plain, ca := httpsLn.Addr().String(), plainLn.Addr().String(), "https://"+caAddr+"/directory"
	httpsLn.Close()
	plainLn.Close()
	der := seedCache(t, startParams{Root: stateDir, CacheDir: "certs"}, ca)
	// The start needs a runtime directory of the user, with mode 0700.
	runtimeDir, rerr := filepath.EvalSymlinks(t.TempDir())
	if rerr != nil {
		t.Fatal(rerr)
	}
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, writeFile(t, validBody(t)))
	cmd.Env = append(os.Environ(), "CKPT_TOKEN="+strings.Repeat("t", 32), "PHANTOM_LISTEN_HTTPS="+https,
		"PHANTOM_LISTEN_HTTP="+plain, "PHANTOM_ACME_CA="+ca, runtimeEnv+"="+runtimeDir)
	out, errb := newStartWriter(), &syncBuf{}
	cmd.Stdout, cmd.Stderr = out, errb
	atBegin, begin := readPressure(), time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var waitErr error
	exited := make(chan struct{})
	go func() { waitErr = cmd.Wait(); close(exited) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-exited })
	// The child writes the start line after it has bound both addresses and started the two serve goroutines.
	// The child can write the line and then end. Then coldHandshake fails with its handshake error.
	startWait{
		who:   "the child",
		out:   out,
		ended: exited,
		info:  func() string { return fmt.Sprintf("%v; stderr %q", waitErr, errb.String()) },

		stderr: errb.String,
	}.until(t, out.started, true)
	slow := func() string { return atBegin.startNote(out.at.Sub(begin), "") }
	coldHandshake(t, https, begin, der, errb, slow).Close()
	cmd.Process.Signal(syscall.SIGTERM)
	<-exited
	if waitErr != nil {
		t.Errorf("after SIGTERM: %v; stderr %q", waitErr, errb.String())
	}
}

const staticName = "a.host.zz"

// mixOpt sets the config that startMixed starts.
type mixOpt struct {
	acme    bool          // keep the acme.names entry
	name    string        // the acme.names entry; "" keeps decoyName
	root    bool          // set acme.ca_root
	private string        // the acme.ca_private list, or ""
	left    time.Duration // time left of the leaf; 0 is 90 days
	remove  bool          // remove the fixture files after checkContent
	seed    bool          // seed the cache, so the client makes no order
	bundle  string        // config lines appended to the file
	// viaServe starts the real serve function, not serveWith.
	viaServe bool
	prep     func(*testing.T, startParams) // runs before the start
	setup    func()                        // runs in the serveSetup seam
}

// mixed is a running sensor with one static name.
// source and ctx come from the WarnExpiry seam.
// get is the GetCertificate function of the server.
type mixed struct {
	r            *running
	cfg          *config.Config
	c            content
	p            startParams
	https, plain string
	source       *listener.CertSource
	ctx          context.Context
	get          func(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// startMixed loads the config of o and parses the files with checkContent.
// Then it starts serveWith with the parsed values.
func startMixed(t *testing.T, o mixOpt) *mixed {
	t.Helper()
	https, plain, ca := openListeners(t)
	d := fixtureDir(t)
	if o.left == 0 {
		o.left = 90 * 24 * time.Hour
	}
	rp := writePEM(t, d, "root.pem", rootPEM(t), 0o644)
	cp := writePEM(t, d, "c.pem", certPEM(t, staticName, -time.Hour, o.left), 0o644)
	kp := writePEM(t, d, "k.key", leafKeyPEM(t), 0o600)
	body := contentBody(t, "", [2]string{cp, kp})
	if !o.acme {
		body = strings.Replace(body, "  names: [decoy.host.zz]\n", "", 1)
	} else if o.name != "" {
		body = strings.Replace(body, "names: [decoy.host.zz]", "names: ["+o.name+"]", 1)
	}
	extra := ""
	if o.root {
		extra += "  ca_root: " + strconv.Quote(rp) + "\n"
	}
	if o.private != "" {
		extra += "  ca_private: [" + o.private + "]\n"
	}
	const caLine = "  ca: \"https://ca.example.invalid\"\n"
	body = strings.Replace(body, caLine, caLine+extra, 1) + o.bundle
	env := []string{"CKPT_TOKEN=" + strings.Repeat("t", 32), "PHANTOM_LISTEN_HTTPS=" + https.Addr().String(),
		"PHANTOM_LISTEN_HTTP=" + plain.Addr().String(), "PHANTOM_ACME_CA=https://" + ca + "/directory"}
	cfg, err := config.Load(writeFile(t, body), env)
	if err != nil {
		t.Fatal(err)
	}
	var se strings.Builder
	c, ok := checkContent(cfg, time.Now(), &se)
	if !ok {
		t.Fatalf("checkContent: %q", se.String())
	}
	if o.remove {
		must(t, os.Remove(rp), os.Remove(cp), os.Remove(kp))
	}
	p := tempState(t, cfg)
	if o.seed {
		caURL, _ := cfg.Get("acme.ca")
		seedCache(t, p, caURL.Str)
	}
	if o.prep != nil {
		o.prep(t, p)
	}
	m := &mixed{cfg: cfg, c: c, p: p, https: https.Addr().String(), plain: plain.Addr().String()}
	sm := seamsOf(t)
	prevWarn, prevServer := sm.warnCerts, sm.newServer
	sm.warnCerts = func(s *listener.CertSource, ctx context.Context, lg *slog.Logger) {
		m.source, m.ctx = s, ctx
		seams{warnCerts: prevWarn}.orDefault().warnCerts(s, ctx, lg)
	}
	sm.newServer = func(cc listener.Config, h http.Handler) (*listener.Server, error) {
		m.get = cc.TLS.GetCertificate
		return seams{newServer: prevServer}.orDefault().newServer(cc, h)
	}
	if o.viaServe {
		m.r = launchViaServe(t, cfg, c, p, o.setup)
	} else {
		m.r = launchContent(t, cfg, c, p, realDeps)
	}
	m.r.waitStarted(t)
	if m.source == nil {
		t.Fatalf("serveWith did not call WarnExpiry; stderr %q", m.r.err.String())
	}
	return m
}

// leaf makes a TLS handshake for name at the https listener.
// It returns the DER bytes of the certificate.
func (m *mixed) leaf(t *testing.T, name string) []byte {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: netWait}, "tcp", m.https, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("handshake for %q: %v; stderr %q", name, err, m.r.err.String())
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].Raw
}

// refuses checks that GetCertificate fails for each name with a gate reason.
// The error is not errNoClient. The source counts one refusal.
func (m *mixed) refuses(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		before := m.source.Refused()
		_, err := m.get(&tls.ClientHelloInfo{ServerName: name})
		if err == nil || errors.Is(err, errNoClient) {
			t.Errorf("GetCertificate(%q) error %v, want a gate error", name, err)
		}
		if n := m.source.Refused() - before; n != 1 {
			t.Errorf("GetCertificate(%q) counted %d refusals, want 1", name, n)
		}
	}
}

// status makes a GET with the Host header host at url.
// It returns the status code and follows no redirect.
func status(t *testing.T, url, host string) int {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: netWait, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestTS27_StartStaticOnly starts a config with tls.certs and no acme.names.
// The start makes no client, no cache and no ACME request.
// The start line has no client text. Stderr has no client text.
// The static name gets its leaf, the hello handler and the redirect (T-S-27).
// The gate refuses a name that is not a decoy name, and an empty name.
// The error is not errNoClient, and the source counts each refusal.
// The test removes the fixture files before the start.
// So the start reads no file again.
func TestTS27_StartStaticOnly(t *testing.T) {
	var news, starts atomic.Int32
	sm := seamsOf(t)
	sm.newACME = func(ap listener.ACMEParams) (*listener.ACME, error) {
		news.Add(1)
		return seams{}.orDefault().newACME(ap)
	}
	sm.startACME = func(ctx context.Context, a *listener.ACME) error {
		starts.Add(1)
		return seams{}.orDefault().startACME(ctx, a)
	}
	m := startMixed(t, mixOpt{remove: true})
	if news.Load() != 0 || starts.Load() != 0 {
		t.Errorf("newACME calls %d, startACME calls %d, want 0 and 0", news.Load(), starts.Load())
	}
	if _, err := os.Lstat(filepath.Join(m.p.Root, m.p.CacheDir)); err == nil {
		t.Error("the start made a certificate cache")
	}
	// The state has no bundle, so the start line has the bundle text only.
	const want = "phantom: started — bundle not healthy\n"
	if got := m.r.out.String(); got != want {
		t.Errorf("start line %q, want %q", got, want)
	}
	if strings.Contains(m.r.err.String(), "certificate client") {
		t.Errorf("stderr %q has the text certificate client", m.r.err.String())
	}
	if !bytes.Equal(m.leaf(t, staticName), m.c.static[0].Cert.Leaf.Raw) {
		t.Error("the handshake did not give the static leaf")
	}
	m.refuses(t, "other.host.zz", "")
	if code := status(t, "https://"+m.https+"/", staticName); code != http.StatusOK {
		t.Errorf("hello handler status %d for the static name, want 200", code)
	}
	if code := status(t, "http://"+m.plain+"/", staticName); code != http.StatusPermanentRedirect {
		t.Errorf("redirect status %d for the static name, want 308", code)
	}
}

// TestTS27_ServeStaticLeaf starts the real serve function with parsed content.
// A handshake for the static name gives the static leaf. The test removes the
// files before the start, so serve uses the parsed values. serve returns 0
// after the cancel through the waitStop seam (T-S-27).
func TestTS27_ServeStaticLeaf(t *testing.T) {
	m := startMixed(t, mixOpt{remove: true, viaServe: true})
	wantPressure(t, m.r)
	if !bytes.Equal(m.leaf(t, staticName), m.c.static[0].Cert.Leaf.Raw) {
		t.Error("the handshake did not give the static leaf")
	}
	m.r.cancel()
	<-m.r.done
	if m.r.code != 0 {
		t.Errorf("serve returned %d, want 0; stderr %q", m.r.code, m.r.err.String())
	}
}

// TestTS27_StartClientParams checks the roots and the private list.
// serveWith gives them to NewACME.
// Names has the acme.names entries only, not the static name (T-S-27).
func TestTS27_StartClientParams(t *testing.T) {
	for _, o := range []mixOpt{{acme: true, seed: true, root: true, private: `"10.0.0.0/8", "192.168.0.0/16"`}, {acme: true, seed: true}} {
		t.Run(fmt.Sprintf("root %v private %q", o.root, o.private), func(t *testing.T) {
			var got listener.ACMEParams
			seamsOf(t).newACME = func(ap listener.ACMEParams) (*listener.ACME, error) {
				got = ap
				return seams{}.orDefault().newACME(ap)
			}
			m := startMixed(t, o)
			if (got.CARoots != nil) != o.root {
				t.Errorf("CARoots nil = %v, want %v", got.CARoots == nil, !o.root)
			}
			if want := m.cfg.PrivateList("acme.ca_private"); !slices.Equal(got.CAPrivate, want) || (len(want) > 0) != (o.private != "") {
				t.Errorf("CAPrivate %v, want %v", got.CAPrivate, want)
			}
			if want := []string{decoyName}; !slices.Equal(got.Names, want) {
				t.Errorf("Names %q, want %q", got.Names, want)
			}
		})
	}
}

// TestTS27_StartClientNames checks that serveWith gives NewACME all the
// acme.names entries, in order. The list in the test is literal (T-S-27).
func TestTS27_StartClientNames(t *testing.T) {
	var got listener.ACMEParams
	seamsOf(t).newACME = func(ap listener.ACMEParams) (*listener.ACME, error) { got = ap; return nil, errors.New("test error") }
	startMixed(t, mixOpt{acme: true, name: "k1.host.zz, k2.host.zz, k3.host.zz"})
	if want := []string{"k1.host.zz", "k2.host.zz", "k3.host.zz"}; !slices.Equal(got.Names, want) {
		t.Errorf("Names given to NewACME = %q, want %q", got.Names, want)
	}
}

// TestTS27_NormalName checks the 0x80 border of normalName. A name with the
// byte 0x80 or more gives false. A name with the byte 0x7F gives true, in lower
// case and with one trailing dot removed (T-S-27).
func TestTS27_NormalName(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"a\x80b.host.zz", "", false},
		{"\x80", "", false},
		{"a.host.zz\xff", "", false},
		{"A\x7Fb.Host.ZZ.", "a\x7fb.host.zz", true},
		{"\x7f", "\x7f", true},
	} {
		if got, ok := normalName(c.in); got != c.want || ok != c.ok {
			t.Errorf("normalName(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// TestTS27_StartClientAbsent checks a mixed config whose client is absent.
// A handshake for the ACME name fails with errNoClient.
// The source counts no gate refusal. The static name gets its leaf (T-S-27).
// The ACME name compare ignores case and one trailing dot.
// A name that is not an ACME name, and an empty name, go to the source.
// The source refuses them: the error is not errNoClient, and it counts each.
// That holds for a name with a byte of 0x80 or more: U+212A is no "k".
func TestTS27_StartClientAbsent(t *testing.T) {
	seamsOf(t).newACME = func(listener.ACMEParams) (*listener.ACME, error) { return nil, errors.New("test error") }
	const acmeName = "kdecoy.host.zz"
	m := startMixed(t, mixOpt{acme: true, name: acmeName})
	for _, name := range []string{acmeName, "KDECOY.host.zz", acmeName + ".", "Kdecoy.Host.ZZ."} {
		if _, err := m.get(&tls.ClientHelloInfo{ServerName: name}); !errors.Is(err, errNoClient) {
			t.Errorf("GetCertificate(%q) error %v, want errNoClient", name, err)
		}
	}
	if n := m.source.Refused(); n != 0 {
		t.Errorf("the source counted %d refusals, want 0", n)
	}
	// The last name is acmeName with U+212A KELVIN SIGN in place of "k".
	m.refuses(t, "other.host.zz", "", "K"+acmeName[1:])
	if !bytes.Equal(m.leaf(t, staticName), m.c.static[0].Cert.Leaf.Raw) {
		t.Error("the handshake did not give the static leaf")
	}
}

// TestTS27_StartMixed checks that a static name gets its leaf.
// The client works. The test removes the files before the start.
// So the roots come from checkContent and not from a second read (T-S-27).
// The static handshake sends no name to the ACME client.
// It fails when one GetCertificate call for a static name makes more than
// 1 allocation.
func TestTS27_StartMixed(t *testing.T) {
	var got listener.ACMEParams
	seamsOf(t).newACME = func(ap listener.ACMEParams) (*listener.ACME, error) {
		got = ap
		return seams{}.orDefault().newACME(ap)
	}
	m := startMixed(t, mixOpt{acme: true, seed: true, root: true, remove: true})
	if got.CARoots == nil {
		t.Error("CARoots is nil: the start did not use the parsed roots")
	}
	if !bytes.Equal(m.leaf(t, staticName), m.c.static[0].Cert.Leaf.Raw) {
		t.Error("the handshake did not give the static leaf")
	}
	// The source adds the refusals of the ACME client to its own count.
	// The client refuses a name that is not an ACME name.
	// So a static name that reaches the client gives a refusal.
	// The seed is a guard only: the result does not depend on it.
	if n := m.source.Refused(); n != 0 {
		t.Errorf("after the static handshake the source counts %d refusals, want 0", n)
	}
	if _, err := m.get(&tls.ClientHelloInfo{ServerName: staticName}); err != nil || m.source.Refused() != 0 {
		t.Errorf("GetCertificate for the static name: error %v, refusals %d", err, m.source.Refused())
	}
	// AllocsPerRun counts the allocations of the whole process. The goroutines
	// of the started sensor allocate too. So stop the sensor before the count.
	// GetCertificate for a static name reads only the source.
	m.r.cancel()
	<-m.r.done
	if allocs := testing.AllocsPerRun(100, func() { m.get(&tls.ClientHelloInfo{ServerName: staticName}) }); allocs > 1 {
		t.Errorf("GetCertificate for a static name makes %v allocations, want at most 1", allocs)
	} else {
		t.Logf("GetCertificate for a static name: %v allocs/op", allocs)
	}
}

// TestTS27_StartExpiryWarning checks the warning line at the start.
// A leaf with 13 days left gives the line. A leaf with 20 days left gives none.
// WarnExpiry gets the context of serveWith. That context has ended when
// serveWith returns. The goroutine of WarnExpiry ends with its context.
func TestTS27_StartExpiryWarning(t *testing.T) {
	for _, c := range []struct {
		left time.Duration
		warn bool
	}{{13 * 24 * time.Hour, true}, {20 * 24 * time.Hour, false}} {
		t.Run(c.left.String(), func(t *testing.T) {
			m := startMixed(t, mixOpt{left: c.left})
			if got := strings.Contains(m.r.err.String(), "static certificate expires in less than 14 days or has expired"); got != c.warn {
				t.Errorf("warning line %v, want %v; stderr %q", got, c.warn, m.r.err.String())
			}
			m.r.cancel()
			<-m.r.done
			if m.ctx.Err() == nil {
				t.Error("the context of WarnExpiry is not the context of serveWith: it did not end")
			}
		})
	}
}

// TestTS27_StartBadEntry checks the start with an entry that
// the source refuses. The start ends with exit 1. The client stops one time,
// before the queue closes. The cache and both listen sockets are closed.
func TestTS27_StartBadEntry(t *testing.T) {
	httpsLn, plainLn, ca := openListeners(t)
	cfg := serveCfg(t, httpsLn.Addr().String(), plainLn.Addr().String(), ca)
	var stderr strings.Builder
	c := content{static: []listener.StaticEntry{{Name: staticName}}} // no Leaf
	var q *event.Queue
	var cache certmagic.Storage
	var stops atomic.Int32
	var closedAtStop bool
	sm := seamsOf(t)
	sm.newACME = func(p listener.ACMEParams) (*listener.ACME, error) {
		cache = p.Storage
		return seams{}.orDefault().newACME(p)
	}
	sm.startACME = func(context.Context, *listener.ACME) error { return nil }
	sm.stopACME = func(a *listener.ACME) { stops.Add(1); closedAtStop = q.Closed(); a.Stop() }
	// A start that does not fail ends at the timeout.
	ctx, cancel := context.WithTimeout(t.Context(), netWait)
	defer cancel()
	if code := serveWith(ctx, serveArgs{seams: *sm, stop: cancel, cfg: cfg, c: c, p: tempState(t, cfg), d: depsWithQueue(&q), stdout: io.Discard, stderr: &stderr}); code != 1 || !strings.Contains(stderr.String(), "decoy listener does not start") {
		t.Errorf("exit %d, stderr %q, want exit 1 and the fixed line", code, stderr.String())
	}
	if stops.Load() != 1 || closedAtStop || q == nil || !q.Closed() {
		t.Errorf("client stops %d, queue closed at the stop %v, queue closed at return %v; want 1, false, true", stops.Load(), closedAtStop, q != nil && q.Closed())
	}
	if cache == nil || cache.Store(t.Context(), "k", []byte("v")) == nil {
		t.Error("the certificate cache is still open")
	}
	if !httpsLn.closed.Load() || !plainLn.closed.Load() {
		t.Errorf("listeners closed %v %v; want true true", httpsLn.closed.Load(), plainLn.closed.Load())
	}
}

// TestTS16_CADirectory checks that the default acme.ca (a shorthand) gives the directory URL of the CA, and
// that an https URL stays as it is (SEC-21).
func TestTS16_CADirectory(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"letsencrypt", "https://acme-v02.api.letsencrypt.org/directory"},
		{"https://ca.example.test:14000/dir", "https://ca.example.test:14000/dir"},
	} {
		cfg, err := config.Load(writeFile(t, validBody(t)), []string{"CKPT_TOKEN=" + strings.Repeat("t", 32), "PHANTOM_ACME_CA=" + c.in})
		if err != nil {
			t.Fatal(err)
		}
		if ca, _ := cfg.Get("acme.ca"); config.CADirectory(ca.Str) != c.want {
			t.Errorf("CADirectory(%q) = %q, want %q", ca.Str, config.CADirectory(ca.Str), c.want)
		}
	}
}
