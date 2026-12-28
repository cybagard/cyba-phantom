package listener

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/sensortime"
)

// sensorTime is the fixed time of the tests below. It is far from the wall
// clock of the host.
var sensorTime = time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)

func fixedClock() time.Time { return sensorTime }

// T-U-30: a request event gets its time from the clock of the handler, not
// from the wall clock.
func TestTU30RequestEventTimeIsOfTheClock(t *testing.T) {
	h, q, _ := newHelloQueue(t, 8)
	h.SetClock(fixedClock)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = helloNames[0]
	h.ServeHTTP(httptest.NewRecorder(), r)
	e, ok := q.TryTake()
	if !ok {
		t.Fatal("no event on the queue")
	}
	if got := e.Record().TS; got != sensorTime.UnixMilli() {
		t.Errorf("request event ts %d, want %d", got, sensorTime.UnixMilli())
	}
}

// T-U-30: a refused event of a server gets its time from Config.Clock.
func TestTU30RefusedEventTimeIsOfTheConfigClock(t *testing.T) {
	cert, _ := testCert(t)
	q, c := testSinks(t, 8)
	cfg := Config{TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, MaxConns: 1,
		HeaderBytes: testHeaderBytes, Queue: q, Counters: c, Clock: fixedClock}
	s, err := New(cfg, okHandler)
	if err != nil {
		t.Fatal(err)
	}
	s.refused.emit(event.ReasonNoServerName, tcpAddr("198.51.100.9"))
	e, ok := q.TryTake()
	if !ok {
		t.Fatal("no event on the queue")
	}
	if got := e.Record().TS; got != sensorTime.UnixMilli() {
		t.Errorf("refused event ts %d, want %d", got, sensorTime.UnixMilli())
	}
}

// benchRecorder gives a recorder and a request for the benchmark.
func benchRecorder(b *testing.B, now event.Clock) (*recorder, *http.Request, *event.Queue) {
	b.Helper()
	q, err := event.NewQueue(1024, event.NewCounters())
	if err != nil {
		b.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	r.RemoteAddr = "198.51.100.7:4000"
	return &recorder{q: q, now: now}, r, q
}

// BenchmarkRecord measures one request event. The case wall is the clock that
// production had before S: nil, which reads time.Now. The case sensor reads S.
func BenchmarkRecord(b *testing.B) {
	boot := time.Minute
	src := sensortime.Source{
		Wall:      time.Now,
		BootClock: func() (time.Duration, error) { return boot, nil },
		BootID:    func() (string, error) { return "11111111-1111-4111-8111-111111111111", nil },
	}
	clk, _, err := sensortime.Start(src, sensortime.StartInput{NextEvent: 1, NextSession: 1})
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct {
		name string
		now  event.Clock
	}{{"wall", nil}, {"sensor", clk.EventClock()}} {
		b.Run(c.name, func(b *testing.B) {
			rc, r, q := benchRecorder(b, c.now)
			b.ReportAllocs()
			for b.Loop() {
				rc.record(r, "example.test", 200)
				q.TryTake()
			}
		})
	}
}
