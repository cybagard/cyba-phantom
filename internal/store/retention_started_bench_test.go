package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/tlog"
)

const (
	// loadChildDir is the state directory of the child. loadChildCap is its
	// cap in bytes.
	loadChildDir = "STORE_RET_CHILD_DIR"
	loadChildCap = "STORE_RET_CHILD_CAP"

	// startedOfferRate is the events for each second that the child offers
	// to the writer during the run.
	startedOfferRate = 500
	// loadQueueDepth is the default of limits.queue_depth.
	loadQueueDepth = 4096
)

// loadSteps are the names of the steps of one run with a cap, in the order
// of runSteps and withCap. loadGroups gives the group of each step.
var (
	loadSteps = []string{"rollup", "rollup-day", "ip-7d", "raw-delete",
		"counter-delete", "event-expire", "token-expire", "session-expire",
		"jump-expire", "field-clear", "mint", "cap", "shrink", "mark"}
	loadGroups = []string{"30d", "30d", "7d", "30d", "30d", "90d", "90d",
		"90d", "90d", "30d", "30d", "cap", "shrink", "mark"}
)

// BenchmarkRetention measures one retention run of the schedule with a cap.
// The writer gets 500 events a second (T-P-13, SEC-39, SEC-41). It is not
// part of make all. The parent makes the database. The child process runs
// the schedule, so it has its own peak. The child prints two times for each
// step and each group, for chunk transactions only. A batch transaction of
// events is not a chunk: the step wrapper tells them apart. The chunk body
// goes from the start of the chunk to its COMMIT. The writer hold goes from
// one chunk start to the next. It has four fields. The body is the chunk
// body. The commit goes from the COMMIT call of the chunk to the next BEGIN
// of any transaction. It holds the COMMIT, the WAL settle and the work of the
// writer before that BEGIN. The batch is the sum of the batch transactions
// in the hold. Each goes from its BEGIN to the next BEGIN. The rest is the
// hold minus the three. The child prints
// the count of each over 100 ms and over 250 ms. For each hold over 100 ms
// it prints one ret-long line. It has the fields and the COMMIT time of the
// batches. It has the WAL bytes, checkpoint sequence and nBackfill at the
// chunk's COMMIT call and at the next BEGIN. It has the change of the GC
// cycles. It has the change of the CPU throttling (-1 when
// /sys/fs/cgroup/cpu.stat is missing). The ret-batch line counts the batch
// transactions. The child prints the queue bytes in the longest chunk
// and the largest queue bytes of the run. It prints the peak RSS (VmHWM) and
// the dropped events. It prints the extra disk against the 90 % line of the
// file system. A chunk hold must not hold a pass. A chunk hold ends at the
// start of a pass, and the pass is its own hold. A pass goes from its PASSIVE
// statement to the next hook. The TRUNCATE checkpoints of the run (the settle
// and the end) end the chunk hold in the same way. They are not passes.
// The child prints the count, the total and the most pages for each kind. The
// kinds are chunk COMMIT, batch COMMIT, pass and TRUNCATE. The pages are the
// change of nBackfill. It prints a line for each COMMIT with a page. It
// prints the longest COMMIT, the longest pass and the largest WAL. It prints
// the p99.9 and the longest time of the chunk holds and of the passes, as
// separate values. The p99.9 is the upper end of its bucket of 1 ms. The
// histogram has a fixed size. Before the run, the child makes 200 writes of
// 4 KiB with fsync in the state directory. It prints their p50, p99 and
// longest time. It prints one ret-host-stall line for each COMMIT with no
// page that took more than 250 ms. A chunk COMMIT goes from the COMMIT call to
// the next hook of the writer, BEGIN or PRAGMA. A batch COMMIT has the time of
// the timing hook. The host gate is on when the fsync p99 is over 50 ms. It is
// also on when such a COMMIT exists. The child ends with one PASS or FAIL line
// for each rule. The rules on the p99.9 of holds and of passes always count.
// The rules on the longest hold and the longest pass give SKIP(host) when the
// gate is on. Run it with -benchtime=1x:
//
//	PHANTOM_HEAD=$(git rev-parse HEAD) \
//	PHANTOM_RETENTION_ROWS=30000000 go test -run '^$' \
//	  -bench '^BenchmarkRetention$' -benchtime=1x -timeout 0 ./internal/store
//
// PHANTOM_RETENTION_ROWS gives the rows of the event table (default 20 000).
// The rows cover 120 days that end now. 1 row in 20 is a refused row. 1 row
// in 20 is a beacon row. 1 in 50 is a callback row with a detail and a body
// prefix.
// The rest, 88 %, are request rows. For 30 M request rows, set the variable
// to 34 100 000. There is a session row, with an address, for each 8 rows.
// There is a token, a mint and an ip_counter row for each 16. So each step
// of the run finds rows. The roll-up and the raw delete take the request,
// refused and beacon rows older than 30 d. The address step takes the
// sessions older than 7 d. The counter delete takes the ip_counter rows
// older than 30 d. The event expire takes the callback rows older than
// 90 d. The jump delete takes the clock_jump rows with an empty range (1 row
// for each 1 000 event rows). The field clear takes the callback rows between
// 30 d and 90 d. The
// child prints rows= for each step. It is the sum of the values that the
// chunks of the step returned. A step can count a row more than one time.
// The cap and shrink steps count their own units. A rule fails for a step
// with 0. The cap is a tenth of the database size at the start. So the cap
// step evicts and the shrink step frees pages. The rule on the longest chunk
// uses the writer hold, as the writer serves no event during it. A chunk that
// runs several steps counts for the last of them. So a step with 0 chunks ran
// inside the chunk of a later step. The database is below TMPDIR.
//
// PHANTOM_RETENTION_MIX=flood makes one new session row and one mint row for
// each request row (T-P-15). The child then prints the header lines, the
// mean chunk time of each step, and one ret-flood line. See
// BenchmarkRetentionFlood. The default mix is the one above.
func BenchmarkRetention(b *testing.B) {
	n := 20_000
	if s := os.Getenv("PHANTOM_RETENTION_ROWS"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < chunkRows {
			b.Fatalf("PHANTOM_RETENTION_ROWS %q: want a number of at least %d", s, chunkRows)
		}
		n = v
	}
	runRetention(b, n)
}

// runRetention makes the database of n event rows and runs the child on it.
func runRetention(b *testing.B, n int) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		b.Skip("no /proc/self/status: the benchmark reads RSS from it")
	}
	state := retentionState(b, n)
	size := fileSize(filepath.Join(state, "events.db")) + fileSize(filepath.Join(state, "events.db-wal"))
	cmd := exec.CommandContext(b.Context(), os.Args[0], "-test.run=^$", "-test.bench=^BenchmarkRetentionChild$", "-test.benchtime=1x")
	cmd.Env = append(os.Environ(), loadChildDir+"="+state, loadChildCap+"="+strconv.FormatInt(max(size/10, mib), 10))
	out, err := cmd.CombinedOutput()
	m := map[string]float64{}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "ret-") || err != nil {
			continue
		}
		fmt.Println(line)
		if fields, ok := strings.CutPrefix(line, "ret-summary "); ok {
			for _, kv := range strings.Fields(fields) {
				k, v, _ := strings.Cut(kv, "=")
				m[k], _ = strconv.ParseFloat(v, 64)
			}
		}
	}
	if m["rss"] == 0 {
		b.Fatalf("child: %v\n%s", err, out)
	}
	b.ReportMetric(m["rss"]/mib, "peak-rss-MiB")
	b.ReportMetric(m["extra"]/mib, "extra-disk-MiB")
	b.ReportMetric(m["hold"], "hold-max-ms")
	b.ReportMetric(m["body"], "chunk-max-ms")
	b.ReportMetric(m["pass"], "pass-max-ms")
	b.ReportMetric(m["hold-p999"], "hold-p999-ms")
	b.ReportMetric(m["pass-p999"], "pass-p999-ms")
	b.ReportMetric(m["dropped"], "dropped")
}

// retentionState makes the database of n event rows for BenchmarkRetention. It
// returns the state directory. The WAL has no bytes at the end.
func retentionState(b *testing.B, n int) string {
	top, err := filepath.EvalSymlinks(b.TempDir())
	check(b, err)
	state := filepath.Join(top, "state")
	check(b, os.Mkdir(state, 0o700))
	db := openState(b, state)
	defer db.Close()
	check(b, Migrate(db, "origin"))
	populate(b, db, n, retentionMix() == mixFlood)
	return finishState(b, db, state, n)
}

// populate fills the tables for n event rows. With flood, each request row has
// one new session row and one mint row (T-P-15). Else it makes the T-P-13 mix.
func populate(b testing.TB, db *sql.DB, n int, flood bool) {
	span := int64(120 * 24 * time.Hour / time.Millisecond)
	base := time.Now().UnixMilli() - span
	fill := func(total int, insert string, extra func(inc int64) []any) {
		fillRows(b, db, span, total, insert, extra)
	}
	sid := "CASE WHEN i % 10 = 0 THEN NULL ELSE " + rollSID("i/8") + " END"
	if flood {
		sid = "CASE WHEN i % 10 = 0 OR i % 50 = 7 THEN NULL ELSE " + rollSID("i") + " END"
	}
	fill(n, "INSERT INTO event (ts, kind, session_id, vhost, path, body_prefix, detail, hash, leaf_index) SELECT ? + i*?, "+
		"CASE WHEN i % 20 = 0 THEN 'refused' WHEN i % 20 = 10 THEN 'beacon' WHEN i % 50 = 7 THEN 'callback' ELSE 'request' END, "+
		sid+", 'www.example.com', '/a/' || hex(randomblob(12)), "+
		"CASE WHEN i % 10 = 0 THEN NULL ELSE zeroblob(100) END, CASE WHEN i % 10 = 0 THEN NULL ELSE '{}' END, "+
		// A callback row has a zero hash and the leaf index i/50. The log
		// gets one zero leaf for each. So the start check of the writer
		// finds the largest leaf index in the log.
		"CASE WHEN i % 50 = 7 THEN zeroblob(32) END, CASE WHEN i % 50 = 7 THEN i / 50 END FROM c",
		func(inc int64) []any { return []any{base, inc} })
	sessions, mints := n/8+1, n/16+1
	if flood {
		sessions = floodSessions(n)
		mints = sessions
		fill(n, floodSessionSQL+" WHERE i % 20 NOT IN (0, 10) AND i % 50 != 7", floodSessionArgs(base))
	} else {
		fill(sessions, "INSERT INTO session (id, first_seen, last_seen, ip, ip_hmac, ja4, h2_fp, ua, hdr_order_hash, family, band) SELECT "+rollSID("i")+
			", ? + i*?, ? + i*?, printf('10.%d.%d.%d', i/65536 % 256, i/256 % 256, i % 256), hex(randomblob(32)), hex(randomblob(18)), hex(randomblob(20)), hex(randomblob(60)), hex(randomblob(8)), 'fam', "+bands+" FROM c",
			func(inc int64) []any { return []any{base, inc, base, inc} })
	}
	fill(n/16+1, "INSERT INTO token (token_id, session_id, trap_id, issued_at, first_cb_at) SELECT "+rollSID("i")+", "+rollSID("i+1")+", 't', ?, ? + i*? FROM c",
		func(inc int64) []any { return []any{base, base, inc} })
	fill(mints, mintSQL, mintArgs(base))
	fill(n/16+1, "INSERT INTO ip_counter SELECT strftime('%Y-%m-%d', (? + i*?) / 1000, 'unixepoch'), hex(randomblob(16)), 1, 0 FROM c",
		func(inc int64) []any { return []any{base, inc} })
	// A clock_jump row with an empty range holds no row, so the jump delete
	// removes it. The other steps ignore it.
	fill(n/1000+1, "INSERT INTO clock_jump (event_from, event_to, session_from, session_to, j, at) SELECT 2, 1, 2, 1, 5, 5 FROM c",
		func(int64) []any { return nil })
}

// finishState checkpoints the database and fills the log with one leaf for each
// callback row. It returns the state directory.
func finishState(b *testing.B, db *sql.DB, state string, n int) string {
	mustExec(b, db, checkpointSQL)
	root, err := os.OpenRoot(state)
	check(b, err)
	defer root.Close()
	lg, err := tlog.OpenLog(root, "tlog")
	check(b, err)
	defer lg.Close()
	for left := (n + 42) / 50; left > 0; left -= 4096 {
		_, err := lg.AppendBatch(make([]tlog.EventHash, min(left, 4096)))
		check(b, err)
	}
	return state
}

// loadStats holds what the hooks of the writer note during the run. The
// writer goroutine sets the step fields. The load goroutine sets the atomic
// ones.
type loadStats struct {
	body, hold         [14]time.Duration
	bodySum            [14]time.Duration // the sum of the chunk bodies
	bodyFill           [14]event.Bytes   // the queue at the longest body
	over100b, over250b [14]int
	over100h, over250h [14]int
	chunks             [14]int
	rows               [14]int      // the sum of the step returns
	maxFill            atomic.Int64 // the most queue bytes, both lanes
	maxDisk            atomic.Int64 // the most database and WAL bytes
	passOver250        int          // the passes over 250 ms
	passOver100        int          // the passes over 100 ms
}

// childDisk returns the bytes of the database file and of its WAL.
func childDisk(dir string) int64 {
	return fileSize(filepath.Join(dir, "events.db")) + fileSize(filepath.Join(dir, "events.db-wal"))
}

// raise raises a maximum.
func raise(a *atomic.Int64, v int64) {
	for old := a.Load(); v > old && !a.CompareAndSwap(old, v); old = a.Load() {
	}
}

// startLoad offers startedOfferRate events each second to q. A tick can be
// late, so each tick offers all that are due. It notes the queue and disk
// peaks in st. The result stops the load and returns the events offered.
func startLoad(q *event.Queue, st *loadStats, dir string) (stop func() int64) {
	stopLoad := make(chan struct{})
	loadDone := make(chan int64)
	go func() {
		tick, start, sent := time.NewTicker(2*time.Millisecond), time.Now(), int64(0)
		defer tick.Stop()
		for {
			select {
			case <-stopLoad:
				loadDone <- sent
				return
			case <-tick.C:
				for ; sent < int64(time.Since(start).Seconds()*startedOfferRate); sent++ {
					if e, err := event.NewEvent(time.Now, event.Input{Kind: event.KindRequest, Vhost: "www.example.com", Method: "GET", Path: "/p"}); err == nil {
						q.Enqueue(e)
					}
				}
				f := q.Bytes()
				raise(&st.maxFill, f.Bulk+f.Evidence)
				raise(&st.maxDisk, childDisk(dir))
			}
		}
	}()
	return func() int64 {
		close(stopLoad)
		return <-loadDone
	}
}

// BenchmarkRetentionChild is the child process of BenchmarkRetention. Without
// its environment variables, it skips.
func BenchmarkRetentionChild(b *testing.B) {
	dir := os.Getenv(loadChildDir)
	if dir == "" {
		b.Skip("child process of BenchmarkRetention")
	}
	capBytes, err := strconv.ParseInt(os.Getenv(loadChildCap), 10, 64)
	check(b, err)
	flood := retentionMix() == mixFlood
	if flood {
		printHeader()
	}
	root, err := os.OpenRoot(dir)
	check(b, err)
	defer root.Close()
	probe := fsyncProbe(b, root)
	db, err := Open(root, "events.db", Options{})
	check(b, err)
	defer db.Close()
	var sessions, events int64
	if flood {
		check(b, db.QueryRow("SELECT (SELECT count(*) FROM session), (SELECT max(id) FROM event)").Scan(&sessions, &events))
	}
	q, err := event.NewQueue(loadQueueDepth, event.NewCounters())
	check(b, err)
	lg, err := tlog.OpenLog(root, "tlog")
	check(b, err)
	defer lg.Close()
	w := NewWriter(db, q, false, nil, Recovery{State: root, Origin: "origin", Log: lg})
	s := NewSchedule(w, 7, 30, 90, nil)
	check(b, s.SetMaxBytes(capBytes, "events.db"))

	var st loadStats
	startDisk := childDisk(dir)
	tr := newHoldTrace(&st, q, dir)
	defer tr.close()
	inner := s.run
	s.run = func(ctx context.Context, steps []retentionStep) error {
		if len(steps) != len(loadSteps) {
			b.Fatalf("%d steps, want %d", len(steps), len(loadSteps))
		}
		wrapped := make([]retentionStep, len(steps))
		for i, step := range steps {
			wrapped[i] = func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
				tr.step, tr.chunk = i, true // only a chunk runs a step
				n, err := step(ctx, tx, limit)
				st.rows[i] += n
				return n, err
			}
		}
		return inner(ctx, wrapped)
	}
	w.beforeBegin, w.beforeCommit, w.beforePragma = tr.beforeBegin, tr.beforeCommit, tr.beforePragma
	w.timing = tr.timing

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { w.Run(ctx); close(runDone) }()
	stopLoad := startLoad(q, &st, dir)

	runStart := time.Now()
	s.runOnce(context.Background())
	// The last hold has the checkpoint and the event.
	tr.finish()
	total := time.Since(runStart)
	raise(&st.maxDisk, childDisk(dir))
	offered := stopLoad()
	q.Close()
	cancel()
	<-runDone

	extra := max(0, st.maxDisk.Load()-startDisk)
	var fs syscall.Statfs_t
	check(b, syscall.Statfs(dir, &fs))
	bs := uint64(fs.Bsize)
	// line is the bytes that the file system can still fill up to 90 %.
	line := int64(float64(fs.Blocks*bs)*0.9) - int64((fs.Blocks-fs.Bfree)*bs)
	dropped := q.Dropped()
	wdrop := w.Stats().Dropped
	droppedTotal := dropped.Bulk + dropped.Evidence + dropped.Invalid + wdrop.Bulk + wdrop.Evidence
	rss := procStatus(b, "VmHWM")

	groups := map[string]*[2]time.Duration{}
	var order []string
	for i, name := range loadSteps {
		fmt.Printf("ret-step %-15s chunks=%d rows=%d body-max=%.1fms body>100ms=%d body>250ms=%d hold-max=%.1fms hold>100ms=%d hold>250ms=%d queue-at-longest-body=%d+%d bytes\n",
			name, st.chunks[i], st.rows[i], ms(st.body[i]), st.over100b[i], st.over250b[i], ms(st.hold[i]), st.over100h[i], st.over250h[i],
			st.bodyFill[i].Bulk, st.bodyFill[i].Evidence)
		g := groups[loadGroups[i]]
		if g == nil {
			g = new([2]time.Duration)
			groups[loadGroups[i]], order = g, append(order, loadGroups[i])
		}
		g[0], g[1] = max(g[0], st.body[i]), max(g[1], st.hold[i])
	}
	var body, hold time.Duration
	var o100b, o250b, o100h, o250h, chunks int
	for i := range loadSteps {
		body, hold = max(body, st.body[i]), max(hold, st.hold[i])
		o100b, o250b, o100h, o250h, chunks = o100b+st.over100b[i], o250b+st.over250b[i], o100h+st.over100h[i], o250h+st.over250h[i], chunks+st.chunks[i]
	}
	for _, g := range order {
		fmt.Printf("ret-group %-6s body-max=%.1fms hold-max=%.1fms\n", g, ms(groups[g][0]), ms(groups[g][1]))
	}
	fmt.Printf("ret-run chunks=%d body>100ms=%d body>250ms=%d hold>100ms=%d hold>250ms=%d total=%.1fs offered=%d (%d a second) cap=%d MiB\n",
		chunks, o100b, o250b, o100h, o250h, total.Seconds(), offered, startedOfferRate, capBytes/mib)
	fmt.Printf("ret-batch transactions=%d longest=%.1fms longest-commit=%.1fms\n", tr.batches, ms(tr.longBatch), ms(tr.longBatchCommit))
	fmt.Printf("ret-commit longest-chunk-commit=%.1fms longest-batch-commit=%.1fms longest-pass=%.1fms pass>250ms=%d longest-truncate=%.1fms\n",
		ms(tr.longCommit), ms(tr.longBatchCommit), ms(tr.longPass), st.passOver250, ms(tr.longTruncate))
	fmt.Printf("ret-holds n=%d p99.9=%.1fms max=%.1fms\n", tr.holds.n, ms(tr.holds.p999()), ms(hold))
	fmt.Printf("ret-passes n=%d p99.9=%.1fms max=%.1fms\n", tr.passes.n, ms(tr.passes.p999()), ms(tr.longPass))
	stalls := tr.stalls[kindChunk] + tr.stalls[kindBatch]
	fmt.Printf("ret-host-stalls chunk=%d batch=%d\n", tr.stalls[kindChunk], tr.stalls[kindBatch])
	gateOn, gateLine := hostGate(probe.p99, stalls)
	fmt.Println(gateLine)
	for k, p := range tr.pages {
		fmt.Printf("ret-pages kind=%s n=%d with-pages=%d total=%d most=%d\n", kindNames[k], p.n, p.moved, p.total, p.most)
	}
	fmt.Printf("ret-wal largest=%.1fMiB\n", float64(tr.maxWAL)/mib)
	fmt.Printf("ret-queue largest=%d bytes (both lanes)\n", st.maxFill.Load())
	fmt.Printf("ret-disk start=%.1fMiB largest=%.1fMiB extra=%.1fMiB line90=%.1fMiB\n", float64(startDisk)/mib, float64(st.maxDisk.Load())/mib, float64(extra)/mib, float64(line)/mib)
	fmt.Printf("ret-dropped queue(bulk=%d evidence=%d invalid=%d) writer(bulk=%d evidence=%d)\n",
		dropped.Bulk, dropped.Evidence, dropped.Invalid, wdrop.Bulk, wdrop.Evidence)
	verdict := func(rule string, ok bool) {
		r := "FAIL"
		if ok {
			r = "PASS"
		}
		fmt.Printf("ret-rule %s: %s\n", r, rule)
	}
	verdict(fmt.Sprintf("peak RSS %.1f MiB + 60 MiB < 300 MiB", float64(rss)/mib), rss+60*mib < 300*mib)
	verdict(fmt.Sprintf("extra disk %.1f MiB below the 90 %% line %.1f MiB", float64(extra)/mib, float64(line)/mib), extra < line)
	verdict(fmt.Sprintf("p99.9 of writer holds %.1f ms <= 250 ms", ms(tr.holds.p999())), tr.holds.p999() <= 250*time.Millisecond)
	verdict(fmt.Sprintf("p99.9 of passes %.1f ms <= 250 ms", ms(tr.passes.p999())), tr.passes.p999() <= 250*time.Millisecond)
	if flood {
		for _, line := range floodLongestRules(gateOn, hold, tr) {
			fmt.Println(line)
		}
	} else {
		fmt.Println(longestRule(gateOn, "writer hold", hold))
		fmt.Println(longestRule(gateOn, "pass", tr.longPass))
	}
	verdict(fmt.Sprintf("dropped events %d == 0", droppedTotal), droppedTotal == 0)
	var idle []string
	for i, name := range loadSteps {
		if st.rows[i] == 0 {
			idle = append(idle, name)
		}
	}
	rule := "every step changed rows"
	if len(idle) > 0 {
		rule += ", 0 rows in " + strings.Join(idle, ", ")
	}
	verdict(rule, len(idle) == 0)
	fmt.Printf("ret-summary rss=%d extra=%d hold=%.3f body=%.3f pass=%.3f hold-p999=%.3f pass-p999=%.3f dropped=%d\n",
		rss, extra, ms(hold), ms(body), ms(tr.longPass), ms(tr.holds.p999()), ms(tr.passes.p999()), droppedTotal)
	if flood {
		printFlood(&st, tr, floodRun{sessions: sessions, events: events, startDisk: startDisk, total: total, rss: rss, extra: extra, dropped: int64(droppedTotal), queueCap: queueCap(b, q)})
	}
}

// fsyncP99Line is the fsync time over which the host gate is on.
const fsyncP99Line = 50 * time.Millisecond

// hostGate tells if the host gate is on, and gives its line. The gate is on
// when the fsync p99 is over fsyncP99Line. It is also on when stalls is not 0.
// Stalls counts the COMMITs with no page over 250 ms.
func hostGate(fsyncP99 time.Duration, stalls int) (on bool, line string) {
	on = fsyncP99 > fsyncP99Line || stalls > 0
	return on, fmt.Sprintf("ret-gate fsync-p99=%.1fms host-stalls=%d state=%s", ms(fsyncP99), stalls, map[bool]string{true: "on", false: "off"}[on])
}

// longestRule gives the rule line of a longest time. It is for the reference
// host, so a gate that is on gives SKIP(host).
func longestRule(gateOn bool, name string, d time.Duration) string {
	rule := fmt.Sprintf("longest %s %.1f ms <= 250 ms", name, ms(d))
	switch {
	case gateOn:
		return "ret-rule SKIP(host): " + rule
	case d <= 250*time.Millisecond:
		return "ret-rule PASS: " + rule
	}
	return "ret-rule FAIL: " + rule
}

// fsyncStat is the time of the fsync probe, in sorted order.
type fsyncStat struct{ p50, p99, max time.Duration }

// fsyncProbe writes 4 KiB to a file in root and calls fsync on it, 200 times.
// It prints the count, the median, the 99th percentile and the longest time,
// and removes the file.
func fsyncProbe(b *testing.B, root *os.Root) fsyncStat {
	const name, n = "fsync-probe", 200
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	check(b, err)
	buf, took := make([]byte, 4096), make([]time.Duration, n)
	for i := range took {
		start := time.Now()
		_, err := f.Write(buf)
		if err == nil {
			err = f.Sync()
		}
		check(b, err)
		took[i] = time.Since(start)
	}
	check(b, f.Close())
	check(b, root.Remove(name))
	slices.Sort(took)
	s := fsyncStat{p50: took[n/2-1], p99: took[n*99/100-1], max: took[n-1]}
	fmt.Printf("ret-fsync n=%d p50=%.2fms p99=%.2fms max=%.2fms\n", n, ms(s.p50), ms(s.p99), ms(s.max))
	return s
}

// addBody notes the chunk body of the step.
func (s *loadStats) addBody(step int, took time.Duration, fill event.Bytes) {
	s.chunks[step]++
	s.bodySum[step] += took
	if took > s.body[step] {
		s.body[step], s.bodyFill[step] = took, fill
	}
	if took > 100*time.Millisecond {
		s.over100b[step]++
	}
	if took > 250*time.Millisecond {
		s.over250b[step]++
	}
}

// addHold notes the hold of the writer that began with a chunk of the step.
func (s *loadStats) addHold(step int, took time.Duration) {
	s.hold[step] = max(s.hold[step], took)
	if took > 100*time.Millisecond {
		s.over100h[step]++
	}
	if took > 250*time.Millisecond {
		s.over250h[step]++
	}
}

// walMark is the state of the WAL at one point. It has the bytes of the WAL.
// It has the checkpoint sequence number of its header (bytes 12-15,
// big-endian). It has nBackfill of the -shm file (offset 96, native byte
// order).
type walMark struct {
	bytes         int64
	seq, backfill uint32
}

// readWAL reads the WAL mark through the files that newHoldTrace opened. A
// close of a second descriptor would drop the locks of SQLite on that file.
func (t *holdTrace) readWAL() (m walMark) {
	var b [16]byte
	m.bytes = fileSize(filepath.Join(t.dir, "events.db-wal"))
	if t.wal != nil {
		if n, _ := t.wal.ReadAt(b[:], 0); n == len(b) {
			m.seq = binary.BigEndian.Uint32(b[12:])
		}
	}
	if t.shm != nil {
		if n, _ := t.shm.ReadAt(b[:4], 96); n == 4 {
			m.backfill = binary.NativeEndian.Uint32(b[:4])
		}
	}
	t.maxWAL = max(t.maxWAL, m.bytes)
	return m
}

// loadMark is the GC cycle count and the CPU throttling counters (-1: no
// cpu.stat) at one point.
type loadMark struct {
	gc                     uint64
	throttled, throttledUS int64
}

var statKeys = [2][]byte{[]byte("nr_throttled "), []byte("throttled_usec ")}

// holdTrace splits the writer hold of each chunk. All hooks run on the writer
// goroutine. finish ends the trace, and the mutex orders it with the hooks.
type holdTrace struct {
	mu   sync.Mutex
	done bool
	st   *loadStats
	q    *event.Queue
	dir  string
	cpu  *os.File // cpu.stat of the cgroup; nil when missing
	wal  *os.File // the WAL file; nil when missing
	shm  *os.File // the shared-memory file of the WAL; nil when missing
	buf  [512]byte
	gcs  []metrics.Sample

	step  int  // set by the step wrapper
	chunk bool // the open transaction ran a step, so it is a chunk
	begin time.Time
	at    loadMark // marks at the BEGIN of the open transaction

	open            bool // a chunk hold is open
	start           time.Time
	startMark       loadMark
	hstep           int
	body, commit    time.Duration
	batch, batchCom time.Duration
	commitAt        time.Time
	pend            commitMark // the COMMIT that the next hook ends
	commitWAL, next walMark
	batchAt         time.Time
	batchOpen       bool

	batches                    int
	longBatch, longBatchCommit time.Duration
	longCommit, longPass       time.Duration
	maxWAL                     int64
	pages                      [numKinds]pageStat

	passOpen bool // a pass is open: it ends at the next hook
	passKind int  // kindPass or kindTruncate
	passAt   time.Time
	passMark walMark

	holds, passes hist // the chunk holds and the PASSIVE passes
	longTruncate  time.Duration
	lastCommit    time.Duration // the COMMIT time of the last batch
	stalls        [numKinds]int // the 0-page COMMITs over 250 ms
	over250       [numHoldKinds]int
	batchMoved    bool        // a batch COMMIT of the hold moved a page
	passPages     func(int64) // a test sets it; nil in the benchmark
}

// The kinds of writer work that copy pages. A COMMIT of a run copies none.
// The pass copies the pages. The TRUNCATE checkpoints of the run (the settle
// and the end) are a kind of their own.
const (
	kindChunk = iota
	kindBatch
	kindPass
	kindTruncate
	numKinds
)

var kindNames = [numKinds]string{"chunk-commit", "batch-commit", "pass", "truncate"}

// histBuckets is the size of a hist: 1 ms buckets up to 10 s, and one overflow
// bucket.
const histBuckets = 10_001

// hist counts times in a fixed set of buckets, so its size does not grow with
// the run.
type hist struct {
	n      int64
	counts [histBuckets]int32
	max    time.Duration
}

func (h *hist) add(d time.Duration) {
	h.counts[min(int(d/time.Millisecond), histBuckets-1)]++
	h.n++
	h.max = max(h.max, d)
}

// p999 returns the upper end of the bucket that holds the 99.9th percentile,
// and never more than the largest time. The overflow bucket gives the largest
// time.
func (h *hist) p999() time.Duration {
	var seen int64
	for i, c := range h.counts {
		if seen += int64(c); seen*1000 >= h.n*999 && h.n > 0 {
			if i == histBuckets-1 {
				return h.max
			}
			return min(time.Duration(i+1)*time.Millisecond, h.max)
		}
	}
	return 0
}

// commitMark is a COMMIT that waits for the next hook. The pages of the COMMIT
// are the change of nBackfill from its mark to the mark at that hook.
type commitMark struct {
	open bool
	kind int
	step int
	mark walMark
}

// pageStat counts the pages of one kind. moved counts the events with at least
// one page.
type pageStat struct {
	n, moved    int
	total, most int64
}

func (p *pageStat) add(pages int64) {
	p.n++
	if pages > 0 {
		p.moved++
	}
	p.total += pages
	p.most = max(p.most, pages)
}

// walPages is the pages that a checkpoint copied from mark a to mark b. A new
// checkpoint sequence is a restart of the WAL, and nBackfill counts from 0.
func walPages(a, b walMark) int64 {
	if b.seq != a.seq {
		return int64(b.backfill)
	}
	return max(0, int64(b.backfill)-int64(a.backfill))
}

func newHoldTrace(st *loadStats, q *event.Queue, dir string) *holdTrace {
	f, _ := os.Open("/sys/fs/cgroup/cpu.stat")
	t := &holdTrace{st: st, q: q, dir: dir, cpu: f, gcs: []metrics.Sample{{Name: "/gc/cycles/total:gc-cycles"}}}
	// The database is open, so both files exist.
	t.wal, _ = os.Open(filepath.Join(dir, "events.db-wal"))
	t.shm, _ = os.Open(filepath.Join(dir, "events.db-shm"))
	return t
}

func (t *holdTrace) close() {
	for _, f := range []*os.File{t.cpu, t.wal, t.shm} {
		if f != nil {
			f.Close()
		}
	}
}

func (t *holdTrace) mark() loadMark {
	metrics.Read(t.gcs)
	m := loadMark{gc: t.gcs[0].Value.Uint64(), throttled: -1, throttledUS: -1}
	if t.cpu != nil {
		n, _ := t.cpu.ReadAt(t.buf[:], 0)
		for rest := t.buf[:n]; len(rest) > 0; {
			var line []byte
			line, rest, _ = bytes.Cut(rest, []byte("\n"))
			for i, p := range [2]*int64{&m.throttled, &m.throttledUS} {
				if v, ok := bytes.CutPrefix(line, statKeys[i]); ok {
					*p, _ = strconv.ParseInt(string(v), 10, 64)
				}
			}
		}
	}
	return m
}

// endBatch ends the open batch transaction at now.
func (t *holdTrace) endBatch(now time.Time) {
	if t.batchOpen {
		d := now.Sub(t.batchAt)
		t.batch, t.batchOpen = t.batch+d, false
		t.longBatch = max(t.longBatch, d)
	}
}

// resolve ends the open COMMIT at now. It counts the pages that the COMMIT
// copied. A chunk COMMIT also sets the commit field of its hold. A COMMIT with
// pages gets one ret-commit-pages line.
func (t *holdTrace) resolve(now time.Time) {
	if !t.pend.open {
		return
	}
	p, next := t.pend, t.readWAL()
	t.pend.open = false
	pages := walPages(p.mark, next)
	t.pages[p.kind].add(pages)
	t.batchMoved = t.batchMoved || (p.kind == kindBatch && pages > 0)
	if pages > 0 {
		fmt.Printf("ret-commit-pages kind=%s step=%s pages=%d wal-bytes=%d\n", kindNames[p.kind], loadSteps[p.step], pages, next.bytes)
	}
	took := t.lastCommit
	if p.kind == kindChunk {
		took = now.Sub(t.commitAt)
		t.commit, t.next = took, next
		t.longCommit = max(t.longCommit, t.commit)
	}
	if pages == 0 && took > hostStall {
		t.stalls[p.kind]++
		fmt.Printf("ret-host-stall kind=%s step=%s took=%.1fms\n", kindNames[p.kind], loadSteps[p.step], ms(took))
	}
}

// hostStall is the time of a COMMIT with no page, over which the host is the
// likely cause.
const hostStall = 250 * time.Millisecond

// endPass ends the open pass at now. A pass over 100 ms gets one line. A
// TRUNCATE checkpoint is not a pass: it counts only as its own kind.
func (t *holdTrace) endPass(now time.Time) {
	if !t.passOpen {
		return
	}
	t.passOpen = false
	took, pages := now.Sub(t.passAt), walPages(t.passMark, t.readWAL())
	t.pages[t.passKind].add(pages)
	if t.passKind == kindTruncate {
		t.longTruncate = max(t.longTruncate, took)
		if took > 250*time.Millisecond {
			t.over250[holdTruncate]++
		}
		return
	}
	if t.passPages != nil {
		t.passPages(pages)
	}
	t.passes.add(took)
	t.longPass = max(t.longPass, took)
	if took > 250*time.Millisecond {
		t.st.passOver250++
		t.over250[holdPass]++
	}
	if took > 100*time.Millisecond {
		t.st.passOver100++
		fmt.Printf("ret-pass-long step=%s pages=%d took=%.1fms\n", loadSteps[t.hstep], pages, ms(took))
	}
}

// beforePragma sees the pass: it is the PASSIVE statement. A TRUNCATE
// checkpoint is seen the same way. The pass is its own hold. It ends the hold
// of the chunk before it, and it lasts until the next hook. The chunk COMMIT
// before it ends at the first PRAGMA statement or BEGIN.
func (t *holdTrace) beforePragma(stmt string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return nil
	}
	now := time.Now()
	t.endPass(now)
	t.resolve(now)
	kind := kindPass
	switch stmt {
	case passiveSQL:
	case checkpointSQL:
		kind = kindTruncate
	default:
		return nil
	}
	t.endBatch(now)
	if t.open {
		t.closeHold(now, t.mark())
		t.open = false
	}
	t.passOpen, t.passKind, t.passAt, t.passMark = true, kind, now, t.readWAL()
	return nil
}

func (t *holdTrace) beforeBegin() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return nil
	}
	now := time.Now()
	t.endPass(now)
	t.resolve(now)
	t.endBatch(now)
	t.begin, t.chunk, t.at = now, false, t.mark()
	raise(&t.st.maxDisk, childDisk(t.dir))
	return nil
}

// beforeCommit tells a chunk from a batch by the flag of the step wrapper.
func (t *holdTrace) beforeCommit(*sql.Tx) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return nil
	}
	now, fill := time.Now(), t.q.Bytes()
	raise(&t.st.maxFill, fill.Bulk+fill.Evidence)
	raise(&t.st.maxDisk, childDisk(t.dir))
	if !t.chunk {
		t.lastCommit = 0
		t.batches, t.batchAt, t.batchOpen = t.batches+1, t.begin, true
		t.pend = commitMark{open: true, kind: kindBatch, step: t.hstep, mark: t.readWAL()}
		return nil
	}
	body := now.Sub(t.begin)
	t.st.addBody(t.step, body, fill)
	if t.open {
		t.closeHold(t.begin, t.at)
	}
	t.open, t.start, t.startMark, t.hstep, t.body = true, t.begin, t.at, t.step, body
	t.commit, t.batch, t.batchCom, t.commitAt, t.batchMoved = 0, 0, 0, now, false
	t.commitWAL = t.readWAL()
	t.pend = commitMark{open: true, kind: kindChunk, step: t.step, mark: t.commitWAL}
	return nil
}

// timing gets the COMMIT time of each batch transaction that has an event.
func (t *holdTrace) timing(_, commit time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.done {
		t.batchCom += commit
		t.lastCommit = commit
		t.longBatchCommit = max(t.longBatchCommit, commit)
	}
}

// finish ends the open hold after the run.
func (t *holdTrace) finish() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.endPass(now)
	t.resolve(now)
	t.endBatch(now)
	if t.open {
		t.closeHold(now, t.mark())
	}
	t.done = true
}

// closeHold ends the hold at end, with the marks of that point. A hold over
// 100 ms gets a ret-long line.
func (t *holdTrace) closeHold(end time.Time, em loadMark) {
	hold := end.Sub(t.start)
	t.st.addHold(t.hstep, hold)
	t.holds.add(hold)
	if hold <= 100*time.Millisecond {
		return
	}
	if hold > 250*time.Millisecond {
		moved := walPages(t.commitWAL, t.next) > 0
		t.over250[classifyHold(t.body, t.commit, t.batchCom, hold-t.body-t.commit-t.batchCom, moved, t.batchMoved)]++
	}
	delta := func(a, b int64) int64 {
		if a < 0 || b < 0 {
			return -1
		}
		return b - a
	}
	fmt.Printf("ret-long step=%s body=%.1fms commit=%.1fms batch=%.1fms batch-commit=%.1fms rest=%.1fms hold=%.1fms "+
		"wal-bytes=%d>%d wal-seq=%d>%d backfill=%d>%d gc-cycles=%d throttled=%d throttled-usec=%d\n",
		loadSteps[t.hstep], ms(t.body), ms(t.commit), ms(t.batch), ms(t.batchCom), ms(hold-t.body-t.commit-t.batch), ms(hold),
		t.commitWAL.bytes, t.next.bytes, t.commitWAL.seq, t.next.seq, t.commitWAL.backfill, t.next.backfill,
		em.gc-t.startMark.gc, delta(t.startMark.throttled, em.throttled), delta(t.startMark.throttledUS, em.throttledUS))
}
