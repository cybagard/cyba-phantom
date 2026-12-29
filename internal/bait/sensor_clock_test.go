package bait

import (
	"database/sql"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/sensortime"
	"github.com/cybagard/cyba-phantom/internal/token"
)

// clockFiles is the bundle of mixedFiles with a callback route and a beacon.
func clockFiles(t *testing.T) map[string]string {
	t.Helper()
	files := mixedFiles(t, 0x09, "f", "n")
	const dir = "vhosts/example.com/"
	files[dir+"routes.json"] = `{"routes":[` +
		`{"path":"/t","template":"` + dir + `t.tmpl","type":"text/html; charset=utf-8"},` +
		`{"path":"/cb","callback":{"query":"ref"}}],` +
		`"beacon":{"script":"` + bcScript + `","post":"` + bcPost + `"}}`
	return files
}

// T-U-30, T-U-18: the test uses the real bait handler and a real store
// writer. S is 2 d behind the wall clock. The mint row, its unit, the three
// event kinds and token.first_cb_at carry S. None carries the wall time. The
// handler reads the clock one time for each request. The ring reads S too, so
// the callback detail has no stale key and no future key.
func TestTU30_BaitMintBeaconAndCallbackTimesCarryS(t *testing.T) {
	const ahead = 48 * time.Hour
	rig := newStoreRig(t)
	src := sensortime.DefaultSource()
	src.Wall = func() time.Time { return time.Now().Add(-ahead) }
	lo := time.Now().Add(-ahead).UnixMilli()
	mustOK(t, rig.w.StartClock(src))
	clk := rig.w.EventClock()
	if clk == nil {
		t.Fatal("the writer has no event clock")
	}
	l := archiveLoader(t, "", clockFiles(t))
	l.Ring().SetClocks(clk, nil)
	_, err := l.Load(true)
	mustOK(t, err)
	h := NewWithDayKey(l, &fallbackFn{}, rig.q, rig.dk)
	reads := 0
	h.SetClock(func() time.Time { reads++; return clk() })
	h.SetRing(l.Ring())
	do := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Host = "example.com"
		w := httptest.NewRecorder()
		serveBounded(t, h, w, r)
		return w
	}

	page := do("GET", "/t", "")
	texts := tokenRE.FindAllString(page.Body.String(), -1)
	if page.Code != 200 || len(texts) != 1 {
		t.Fatalf("page: code %d, tokens %v", page.Code, texts)
	}
	script := do("GET", bcScript, "")
	parts := strings.Split(script.Body.String(), `"`)
	if len(parts) != 5 || len(parts[3]) != 26 {
		t.Fatalf("script %q has no ticket", script.Body.String())
	}
	if w := do("POST", bcPost, parts[3]); w.Code != 204 {
		t.Fatalf("beacon: code %d", w.Code)
	}
	if w := do("GET", "/cb?ref="+texts[0], ""); w.Code != 204 {
		t.Fatalf("callback: code %d", w.Code)
	}
	if reads != 4 {
		t.Errorf("%d clock reads for 4 requests, want 4", reads)
	}
	rig.drain(t)
	hi := time.Now().Add(-ahead).UnixMilli()
	wallUnit := token.Unit(time.Now())

	var unit uint32
	var issued int64
	n := countOf(t, rig.db, "SELECT count(*) FROM mint")
	if n != 1 {
		t.Fatalf("%d mint rows, want 1", n)
	}
	mustOK(t, rig.db.QueryRow("SELECT unit, issued_at FROM mint").Scan(&unit, &issued))
	if issued < lo || issued > hi {
		t.Errorf("mint.issued_at %d, want S in [%d, %d]", issued, lo, hi)
	}
	if want := token.Unit(time.UnixMilli(issued)); unit != want || unit == wallUnit {
		t.Errorf("mint unit %d, want the unit of S %d and not the wall unit %d", unit, want, wallUnit)
	}
	for _, kind := range []string{"request", "beacon", "callback"} {
		var cnt int
		var first, last int64
		mustOK(t, rig.db.QueryRow("SELECT count(*), coalesce(min(ts), 0), coalesce(max(ts), 0) FROM event WHERE kind = ?", kind).Scan(&cnt, &first, &last))
		if cnt == 0 {
			t.Errorf("no %s event stored", kind)
		} else if first < lo || last > hi {
			t.Errorf("%s event ts in [%d, %d], want S in [%d, %d]", kind, first, last, lo, hi)
		}
	}
	var ts int64
	mustOK(t, rig.db.QueryRow("SELECT ts FROM event WHERE kind = 'request' AND path = '/t'").Scan(&ts))
	if ts != issued {
		t.Errorf("request event ts %d, mint.issued_at %d: one request, one read of S", ts, issued)
	}
	var detail sql.NullString
	mustOK(t, rig.db.QueryRow("SELECT detail FROM event WHERE kind = 'callback'").Scan(&detail))
	for _, key := range []string{`"stale"`, `"future"`} {
		if strings.Contains(detail.String, key) {
			t.Errorf("callback detail %q has the key %s: the ring reads the wall clock", detail.String, key)
		}
	}
	var cb int64
	mustOK(t, rig.db.QueryRow("SELECT first_cb_at FROM token").Scan(&cb))
	if cb < lo || cb > hi {
		t.Errorf("token.first_cb_at %d, want S in [%d, %d]", cb, lo, hi)
	}
}

// T-U-30: a nil clock keeps the wall clock of the handler. The clock is nil
// when the store did not open or the writer saw a stop marker. Then no row is
// written.
func TestTU30_BaitNilClockKeepsWallClock(t *testing.T) {
	h := New(fixedSource{mixedBundle(t, 0x09, "f", "n")}, &fallbackFn{}, queueOf(t, 4))
	h.SetClock(nil)
	if h.now == nil {
		t.Fatal("a nil clock removed the wall clock")
	}
	before := time.Now()
	at := h.now()
	if at.Before(before) || at.After(time.Now()) {
		t.Errorf("time %v is not the wall time", at)
	}
}
