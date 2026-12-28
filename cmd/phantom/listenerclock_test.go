package main

import (
	"bufio"
	"crypto/tls"
	"database/sql"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/sensortime"
	"github.com/cybagard/cyba-phantom/internal/store"
	"github.com/cybagard/cyba-phantom/internal/testutil"
)

// refusedRows counts the refused events of the store of p on its own
// connection. It gives 0 when the store cannot be read.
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
// their session rows with S. The wall clock of the source is 2 d after the
// host time. At the first start, S is that wall time. So a stored time
// from the host wall clock is 2 d before S.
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
		src.Wall = func() time.Time { return time.Now().Add(ahead) }
		return w.StartClock(src)
	}
	lo := time.Now().Add(ahead).UnixMilli()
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
	hi := time.Now().Add(ahead).UnixMilli()

	withState(t, p, p.StorePath, func(db *sql.DB) {
		for _, kind := range []string{"request", "refused"} {
			var n int
			var min, max int64
			err := db.QueryRow("SELECT count(*), coalesce(min(ts), 0), coalesce(max(ts), 0) FROM event WHERE kind = ?", kind).Scan(&n, &min, &max)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				t.Errorf("no %s event stored", kind)
			}
			if n > 0 && (min < lo || max > hi) {
				t.Errorf("%s event ts in [%d, %d], want S in [%d, %d]", kind, min, max, lo, hi)
			}
		}
		var n int
		var min, max int64
		if err := db.QueryRow("SELECT count(*), coalesce(min(first_seen), 0), coalesce(max(last_seen), 0) FROM session").Scan(&n, &min, &max); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Error("no session row stored")
		}
		if n > 0 && (min < lo || max > hi) {
			t.Errorf("session times in [%d, %d], want S in [%d, %d]", min, max, lo, hi)
		}
	})
}
