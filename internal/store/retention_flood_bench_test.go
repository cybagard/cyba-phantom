package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/tlog"
)

const (
	// mixEnv chooses the data of BenchmarkRetention: "default" or "flood".
	mixEnv   = "PHANTOM_RETENTION_MIX"
	mixFlood = "flood"
	// floodAddressDays is the age below which a session row has an address.
	// It is 8 days, not 7. A daily run finds one day of rows that crossed
	// the 7-day line with an address. The 7-day step clears them.
	floodAddressDays = 8

	pauseChildDir  = "STORE_PAUSE_CHILD_DIR"
	pauseChildNeed = "STORE_PAUSE_CHILD_NEED"
	// pauseStartUse is the block use at the start of a pause run, in percent.
	pauseStartUse = 91
	// pauseCapBytes is the cap of the pause run. A small file gets a lower cap,
	// so that the floor of half the cap stays below the target.
	pauseCapBytes = 10_000_000_000
)

// bands gives the band of a session row from its number.
const bands = "CASE i % 4 WHEN 0 THEN 'human' WHEN 1 THEN 'crawler' WHEN 2 THEN 'agent-likely' ELSE 'agent-confirmed' END"

// floodSessionSQL inserts a session row of production shape: an id, a JA4
// text and an ip_hmac. The id comes from the row number. It has the length of
// a production id, but it is hex. The address is only on a row that is
// younger than the last argument.
var floodSessionSQL = "INSERT INTO session (id, first_seen, last_seen, ip, ip_hmac, ja4, h2_fp, ua, hdr_order_hash, family, band) SELECT " + rollSID("i") +
	", ? + i*?, ? + i*?, CASE WHEN ? + i*? > ? THEN printf('2001:db8:%x:%x::%x', i/65536 % 65536, i/256 % 256, i % 65536) END, " +
	"lower(hex(randomblob(32))), 't13d' || printf('%04d', i % 10000) || 'h2_' || lower(hex(randomblob(6))) || '_' || lower(hex(randomblob(6))), " +
	"hex(randomblob(20)), hex(randomblob(60)), hex(randomblob(8)), 'fam', " + bands + " FROM c"

// mintSQL inserts the mint rows of one row for each number.
const mintSQL = `INSERT INTO mint SELECT substr(x'000102', 1 + i % 3, 1), ((? + i*?) / 1000 - ?) / 600 % ?, i, 10, 's', ? + i*? FROM c`

func floodSessionArgs(base int64) func(inc int64) []any {
	cut := time.Now().Add(-floodAddressDays * 24 * time.Hour).UnixMilli()
	return func(inc int64) []any { return []any{base, inc, base, inc, base, inc, cut} }
}

func mintArgs(base int64) func(inc int64) []any {
	epoch := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	return func(inc int64) []any { return []any{base, inc, epoch, event.MintUnitLimit, base, inc} }
}

// fillRows runs insert for the rows 0 to total-1 in batches of 100 000. The
// rows are spread over span. The query gets the batch and inc.
func fillRows(tb testing.TB, db *sql.DB, span int64, total int, insert string, extra func(inc int64) []any) {
	const rec = "WITH RECURSIVE c(i) AS (SELECT ? UNION ALL SELECT i+1 FROM c WHERE i < ?) "
	inc := max(1, span/int64(total))
	for off := 0; off < total; off += 100_000 {
		args := []any{off, off + min(100_000, total-off) - 1}
		mustExec(tb, db, rec+insert, append(args, extra(inc)...)...)
	}
}

// retentionMix returns the mix of the benchmark: "default" or mixFlood.
func retentionMix() string {
	switch v := os.Getenv(mixEnv); v {
	case "", "default":
		return "default"
	case mixFlood:
		return v
	default:
		panic(mixEnv + ": want default or flood")
	}
}

// floodSessions returns the request rows of n event rows. It is the count of
// the session rows of the flood mix.
func floodSessions(n int) int {
	v := n / 100 * 88
	for i := range n % 100 {
		if i%20 != 0 && i%20 != 10 && i%50 != 7 {
			v++
		}
	}
	return v
}

// floodEvents returns the event rows with at least the given request rows.
func floodEvents(requests int) int {
	n := requests * 100 / 88
	for floodSessions(n) < requests {
		n++
	}
	return n
}

// printHeader prints the limits of the cgroup, and the uptime and the load of
// the host. It also prints the commit under test. The caller sets the commit
// in the environment variable PHANTOM_HEAD. If it is not set, the line says
// "missing".
func printHeader() {
	for _, f := range []string{"/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.swap.max", "/proc/uptime"} {
		v := "missing"
		if d, err := os.ReadFile(f); err == nil {
			v = strings.TrimSpace(string(d))
		}
		fmt.Printf("ret-header %s=%s\n", path.Base(f), v)
	}
	load := "missing"
	if d, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(d))
		load = strings.Join(f[:min(3, len(f))], " ")
	}
	fmt.Printf("ret-header loadavg=%s\n", load)
	head := os.Getenv("PHANTOM_HEAD")
	if head == "" {
		head = "missing"
	}
	fmt.Printf("ret-header head=%s\n", head)
}

// longestHold returns the longest hold of the run and its kind: the name of a
// chunk step, "pass" or "truncate".
func longestHold(st *loadStats, tr *holdTrace) (time.Duration, string) {
	best, kind := tr.longPass, "pass"
	if tr.longTruncate > best {
		best, kind = tr.longTruncate, "truncate"
	}
	for i, h := range st.hold {
		if h > best {
			best, kind = h, loadSteps[i]
		}
	}
	return best, kind
}

// The kinds of a hold over 250 ms in the flood mix.
const (
	holdStatement = iota
	holdCommitNoPage
	holdPass
	holdTruncate
	numHoldKinds
)

var holdKindNames = [numHoldKinds]string{"statement", "commit-no-page", "pass", "truncate"}

// classifyHold gives the kind of a chunk hold over 250 ms. The hold has four
// parts: the chunk body, the chunk COMMIT, the COMMITs of the batches, and the
// rest. The longest part decides. A tie goes to the body, then to the rest.
// The kind is commit-no-page when the longest part is a COMMIT that moved no
// page. Every other hold is a statement hold.
func classifyHold(body, commit, batchCommit, rest time.Duration, chunkMoved, batchMoved bool) int {
	switch longest := max(body, commit, batchCommit, rest); {
	case longest == body || longest == rest:
		return holdStatement
	case longest == commit && !chunkMoved, longest == batchCommit && !batchMoved:
		return holdCommitNoPage
	}
	return holdStatement
}

// floodLongestRule gives the rule line of a longest time in the flood mix.
// bad is the count of the holds over 250 ms that the host cannot cause. what
// says what they are. A value of 250 ms or less passes. A gate that is on
// gives SKIP(host) only for a longer value with a bad count of 0.
func floodLongestRule(gateOn bool, name string, d time.Duration, bad int, what string) string {
	if d > 250*time.Millisecond && bad > 0 {
		return fmt.Sprintf("ret-rule FAIL: longest %s %.1f ms <= 250 ms; %d %s", name, ms(d), bad, what)
	}
	return longestRule(gateOn && d > 250*time.Millisecond, name, d)
}

// floodLongestRules gives the two rule lines of the longest values in the flood
// mix. A TRUNCATE is a writer hold: the gate never excuses it.
func floodLongestRules(gateOn bool, hold time.Duration, tr *holdTrace) []string {
	return []string{
		floodLongestRule(gateOn, "writer hold", max(hold, tr.longTruncate), tr.over250[holdStatement]+tr.over250[holdTruncate],
			"writer holds over 250 ms are not a COMMIT with no page"),
		floodLongestRule(gateOn, "pass", tr.longPass, tr.over250[holdPass], "passes over 250 ms"),
	}
}

// over250Line gives the count of the holds over 250 ms for each kind.
func over250Line(tr *holdTrace) string {
	s := "ret-over250"
	for k, name := range holdKindNames {
		s += fmt.Sprintf(" %s=%d", name, tr.over250[k])
	}
	return s
}

// chunkHoldsOver returns the chunk holds over 100 ms and over 250 ms.
func chunkHoldsOver(st *loadStats) (o100, o250 int) {
	for i := range loadSteps {
		o100, o250 = o100+st.over100h[i], o250+st.over250h[i]
	}
	return o100, o250
}

// queueCap returns the byte cap of the two lanes of q. The queue has no
// accessor, so it reads the fields. It fails when a field is gone or not an
// integer, for example after a rename.
func queueCap(tb testing.TB, q *event.Queue) int64 {
	tb.Helper()
	v := reflect.ValueOf(q).Elem()
	var sum int64
	for _, name := range []string{"bulkCap", "evidenceCap"} {
		f := v.FieldByName(name)
		if !f.IsValid() || !f.CanInt() {
			tb.Fatalf("event.Queue field %s: want an integer field; the field is missing or has another type", name)
		}
		sum += f.Int()
	}
	return sum
}

// floodRun is what the child of the flood mix knows in addition to the trace.
type floodRun struct {
	sessions, events, startDisk int64
	total                       time.Duration
	rss, extra, dropped         int64
	queueCap                    int64
}

// printFlood prints the mean chunk time of each step and the ret-flood line.
// The mean is the sum of the chunk bodies over the chunks.
func printFlood(st *loadStats, tr *holdTrace, r floodRun) {
	mean := func(name string) float64 {
		i := slices.Index(loadSteps, name)
		if st.chunks[i] == 0 {
			return 0
		}
		return ms(st.bodySum[i]) / float64(st.chunks[i])
	}
	for i, name := range loadSteps {
		fmt.Printf("ret-mean %-15s chunks=%d mean=%.2fms\n", name, st.chunks[i], mean(name))
	}
	o100, o250 := chunkHoldsOver(st)
	fmt.Println(over250Line(tr))
	fmt.Printf("ret-queue-cap peak=%d cap=%d fill=%.2f%%\n", st.maxFill.Load(), r.queueCap, 100*float64(st.maxFill.Load())/float64(r.queueCap))
	hold, kind := longestHold(st, tr)
	fmt.Printf("ret-flood sessions=%d events=%d db-start=%d total=%.1fs hold-max=%.1fms hold-kind=%s chunk-hold>100ms=%d chunk-hold>250ms=%d "+
		"pass>100ms=%d pass>250ms=%d mean-session-ms=%.2f mean-cap-ms=%.2f rss=%d wal-max=%d extra=%d dropped=%d\n",
		r.sessions, r.events, r.startDisk, r.total.Seconds(), ms(hold), kind, o100, o250, st.passOver100, st.passOver250,
		mean("session-expire"), mean("cap"), r.rss, tr.maxWAL, r.extra, r.dropped)
}

// BenchmarkRetentionFlood runs BenchmarkRetention with the flood mix at each
// size (T-P-15, SEC-39, SEC-41). The mix has one new session row and one mint
// row for each request row. The cap is on. The child prints the per-run lines.
// Run it with -benchtime=1x:
//
//	PHANTOM_HEAD=$(git rev-parse HEAD) \
//	PHANTOM_FLOOD_ROWS=1000000,2000000 go test -run '^$' \
//	  -bench '^BenchmarkRetentionFlood$' -benchtime=1x -timeout 0 \
//	  ./internal/store
//
// PHANTOM_FLOOD_ROWS is a list of request rows. It is also the count of
// session rows (default 20000,40000). The event table has more rows: refused,
// beacon and callback rows are added. The session rows cover 120 days that end
// now. An address is on the rows of the last 8 days. The rows of 7 to 8 days
// are the work of the 7-day address step, as in a daily run.
func BenchmarkRetentionFlood(b *testing.B) {
	sizes := []int{20_000, 40_000}
	if s := os.Getenv("PHANTOM_FLOOD_ROWS"); s != "" {
		sizes = sizes[:0]
		for _, f := range strings.Split(s, ",") {
			v, err := strconv.Atoi(f)
			if err != nil || v < chunkRows {
				b.Fatalf("PHANTOM_FLOOD_ROWS %q: want numbers of at least %d, with commas", s, chunkRows)
			}
			sizes = append(sizes, v)
		}
	}
	for _, n := range sizes {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			b.Setenv(mixEnv, mixFlood)
			runRetention(b, floodEvents(n))
		})
	}
}

// droppedAll returns the events that the queue and the writer dropped.
func droppedAll(q *event.Queue, w *Writer) int64 {
	d, wd := q.Dropped(), w.Stats().Dropped
	return int64(d.Bulk + d.Evidence + d.Invalid + wd.Bulk + wd.Evidence)
}

// BenchmarkRetentionPause measures one pause run (SEC-45, T-P-15). The
// database is the state at the cap under a flood: session and mint rows, and
// no request row. The child has a cap and a disk guard on a modeled file
// system. The use is 91 % at the start, so the writer pauses. The need to
// 84 % is PHANTOM_PAUSE_NEED bytes. The check of the schedule starts the run.
// The writer gets 500 events a second. The child prints one ret-pause row.
// Run it with -benchtime=1x:
//
//	PHANTOM_HEAD=$(git rev-parse HEAD) \
//	PHANTOM_PAUSE_SESSIONS=23000000 PHANTOM_PAUSE_NEED=1200000000 \
//	  go test -run '^$' -bench '^BenchmarkRetentionPause$' \
//	  -benchtime=1x -timeout 0 ./internal/store
//
// PHANTOM_PAUSE_SESSIONS is the count of session rows, and of mint rows
// (default 20000). Their last_seen covers 23 days that end now. The default
// need is a tenth of the file. The cap is 10 GB, or the file when it is
// smaller.
func BenchmarkRetentionPause(b *testing.B) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		b.Skip("no /proc/self/status: the benchmark reads RSS from it")
	}
	n, need := 20_000, int64(0)
	if s := os.Getenv("PHANTOM_PAUSE_SESSIONS"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < chunkRows {
			b.Fatalf("PHANTOM_PAUSE_SESSIONS %q: want a number of at least %d", s, chunkRows)
		}
		n = v
	}
	if s := os.Getenv("PHANTOM_PAUSE_NEED"); s != "" {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < 1 {
			b.Fatalf("PHANTOM_PAUSE_NEED %q: want a number of bytes", s)
		}
		need = v
	}
	top, err := filepath.EvalSymlinks(b.TempDir())
	check(b, err)
	state := filepath.Join(top, "state")
	check(b, os.Mkdir(state, 0o700))
	db := openState(b, state)
	check(b, Migrate(db, "origin"))
	span := int64(23 * 24 * time.Hour / time.Millisecond)
	base := time.Now().UnixMilli() - span
	fillRows(b, db, span, n, floodSessionSQL, floodSessionArgs(base))
	fillRows(b, db, span, n, mintSQL, mintArgs(base))
	mustExec(b, db, checkpointSQL)
	check(b, db.Close())
	root, err := os.OpenRoot(state)
	check(b, err)
	defer root.Close()
	lg, err := tlog.OpenLog(root, "tlog")
	check(b, err)
	check(b, lg.Close())
	cmd := exec.CommandContext(b.Context(), os.Args[0], "-test.run=^$", "-test.bench=^BenchmarkRetentionPauseChild$", "-test.benchtime=1x")
	cmd.Env = append(os.Environ(), pauseChildDir+"="+state, pauseChildNeed+"="+strconv.FormatInt(need, 10))
	out, err := cmd.CombinedOutput()
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "ret-") && err == nil {
			fmt.Println(line)
			found = found || strings.HasPrefix(line, "ret-pause ")
		}
	}
	if !found {
		b.Fatalf("child: %v\n%s", err, out)
	}
}

// BenchmarkRetentionPauseChild is the child process of BenchmarkRetentionPause.
// Without its environment variables, it skips.
func BenchmarkRetentionPauseChild(b *testing.B) {
	dir := os.Getenv(pauseChildDir)
	if dir == "" {
		b.Skip("child process of BenchmarkRetentionPause")
	}
	need, err := strconv.ParseInt(os.Getenv(pauseChildNeed), 10, 64)
	check(b, err)
	printHeader()
	root, err := os.OpenRoot(dir)
	check(b, err)
	defer root.Close()
	db, err := Open(root, "events.db", Options{})
	check(b, err)
	defer db.Close()
	q, err := event.NewQueue(loadQueueDepth, event.NewCounters())
	check(b, err)
	lg, err := tlog.OpenLog(root, "tlog")
	check(b, err)
	defer lg.Close()
	count := func() (sessions, mints int64) {
		check(b, db.QueryRow("SELECT (SELECT count(*) FROM session), (SELECT count(*) FROM mint)").Scan(&sessions, &mints))
		return sessions, mints
	}
	sessions0, mint0 := count()
	fileBefore := childDisk(dir)
	if need <= 0 {
		need = fileBefore / 10
	}
	// The model has T blocks of 1 byte. The use is (other + file) / T. At the
	// start it is pauseStartUse %, and the need to pauseTarget % is need.
	total := need * 100 / (pauseStartUse - pauseTarget)
	other := total*pauseStartUse/100 - fileBefore
	if other < 0 {
		b.Fatalf("the file %d bytes is too large for a need of %d bytes", fileBefore, need)
	}
	read := func(*os.File) (statfs, error) {
		free := max(0, total-other-childDisk(dir))
		return statfs{blocks: uint64(total), bfree: uint64(free), bavail: uint64(free), unit: 1}, nil
	}
	g, err := OpenDiskGuard(root, "tlog", "events.db")
	check(b, err)
	defer g.Close()
	g.fsRead = read
	g.measure = func(f *os.File) (float64, error) {
		st, err := read(f)
		return st.block().use(), err
	}
	w := NewWriter(db, q, false, nil, Recovery{State: root, Origin: "origin", Log: lg})
	w.SetDiskGuard(g)
	s := NewSchedule(w, 7, 30, 90, nil)
	capBytes := min(pauseCapBytes, fileBefore)
	check(b, s.SetMaxBytes(capBytes, "events.db"))

	// A pause run has two steps. They count as the cap and shrink steps.
	var st loadStats
	first := slices.Index(loadSteps, "cap")
	tr := newHoldTrace(&st, q, dir)
	defer tr.close()
	inner := s.run
	s.run = func(ctx context.Context, steps []retentionStep) error {
		if len(steps) != 2 {
			b.Fatalf("%d steps, want 2", len(steps))
		}
		wrapped := make([]retentionStep, len(steps))
		for i, step := range steps {
			wrapped[i] = func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
				tr.step, tr.chunk = first+i, true
				return step(ctx, tx, limit)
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
	for wait := time.Now(); !w.Paused(); time.Sleep(time.Millisecond) {
		if time.Since(wait) > 30*time.Second {
			b.Fatal("the writer did not pause")
		}
	}
	pausedAt, dropped0 := time.Now(), droppedAll(q, w)
	fileBefore = childDisk(dir)
	now, _, err := s.read()
	check(b, err)
	runStart := time.Now()
	s.checkPause(context.Background(), now)
	tr.finish()
	took, dropped := time.Since(runStart), droppedAll(q, w)-dropped0
	for w.Paused() && time.Since(pausedAt) < 30*time.Second {
		time.Sleep(time.Millisecond)
	}
	paused, resumed := time.Since(pausedAt), !w.Paused()
	fileAfter := childDisk(dir)
	stopLoad()
	q.Close()
	cancel()
	<-runDone
	sessions1, mint1 := count()
	o100, o250 := chunkHoldsOver(&st)
	hold, kind := longestHold(&st, tr)
	fmt.Printf("ret-pause run=%.2fs sessions-evicted=%d mint-evicted=%d evict-chunks=%d shrink-chunks=%d hold-max=%.1fms hold-kind=%s "+
		"chunk-hold>100ms=%d chunk-hold>250ms=%d pass>100ms=%d pass>250ms=%d dropped=%d paused=%.2fs resumed=%t rss=%d file-before=%d file-after=%d cap=%d need=%d\n",
		took.Seconds(), sessions0-sessions1, mint0-mint1, st.chunks[first], st.chunks[first+1], ms(hold), kind,
		o100, o250, st.passOver100, st.passOver250, dropped, paused.Seconds(), resumed, procStatus(b, "VmHWM"), fileBefore, fileAfter, capBytes, need)
}

// TestTP15FloodFixtureShape checks the flood mix at a small size (T-P-15). Each
// request row has one session row and one mint row. Only a session row of the
// last 8 days has an address. The rows of 7 to 8 days are the work of the
// 7-day address step.
func TestTP15FloodFixtureShape(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	check(t, os.Mkdir(state, 0o700))
	root, err := os.OpenRoot(state)
	check(t, err)
	defer root.Close()
	db, err := Open(root, "events.db", Options{})
	check(t, err)
	defer db.Close()
	check(t, Migrate(db, "origin"))
	const n = 1000
	now := time.Now()
	cut := now.Add(-8 * 24 * time.Hour).UnixMilli()
	line7 := now.Add(-7 * 24 * time.Hour).UnixMilli()
	populate(t, db, n, true)
	count := func(where string) (v int) {
		check(t, db.QueryRow("SELECT count(*) FROM "+where).Scan(&v))
		return v
	}
	req := count("event WHERE kind = 'request'")
	if req != floodSessions(n) || req == 0 {
		t.Fatalf("%d request rows, want %d", req, floodSessions(n))
	}
	for table, got := range map[string]int{"session": count("session"), "mint": count("mint"),
		"request rows with a session": count("event e JOIN session s ON s.id = e.session_id WHERE e.kind = 'request'")} {
		if got != req {
			t.Errorf("%s: %d rows, want %d", table, got, req)
		}
	}
	if old := count(fmt.Sprintf("session WHERE ip IS NOT NULL AND last_seen <= %d", cut)); old != 0 {
		t.Errorf("%d session rows older than 8 days have an address", old)
	}
	if old := count(fmt.Sprintf("session WHERE ip IS NOT NULL AND first_seen <= %d", cut)); old != 0 {
		t.Errorf("%d session rows with a first_seen older than 8 days have an address", old)
	}
	var oldest int64
	check(t, db.QueryRow("SELECT min(last_seen) FROM session").Scan(&oldest))
	if age := now.Sub(time.UnixMilli(oldest)); age < 119*24*time.Hour {
		t.Errorf("the oldest last_seen is %s old, want at least 119 days", age)
	}
	if bad := count("session WHERE ip_hmac GLOB '*[^0-9a-f]*'"); bad != 0 {
		t.Errorf("%d session rows with an ip_hmac that is not lower-case hex", bad)
	}
	if step := count(fmt.Sprintf("session WHERE ip IS NOT NULL AND last_seen <= %d AND last_seen > %d", line7, cut)); step == 0 {
		t.Error("no session row of 7 to 8 days has an address")
	}
	if recent, none := count("session WHERE ip IS NOT NULL"), count("session WHERE ip IS NULL"); recent == 0 || none == 0 {
		t.Errorf("%d rows with an address, %d with none: want both", recent, none)
	}
	if bad := count("session WHERE length(ja4) != 36 OR length(ip_hmac) != 64"); bad != 0 {
		t.Errorf("%d session rows with a JA4 or ip_hmac of the wrong length", bad)
	}
}

// TestTP15FloodRuleLines checks the rule lines of the longest values in the
// flood mix (T-P-15). A TRUNCATE of over 250 ms is a writer hold that the host
// gate does not excuse.
func TestTP15FloodRuleLines(t *testing.T) {
	const what = "writer holds over 250 ms are not a COMMIT with no page"
	const long, short = 300 * time.Millisecond, 40 * time.Millisecond
	for _, c := range []struct {
		name   string
		gateOn bool
		d      time.Duration
		bad    int
		want   string
	}{
		{"gate off, long", false, long, 0, "ret-rule FAIL: longest writer hold 300.0 ms <= 250 ms"},
		{"gate on, long, no bad hold", true, long, 0, "ret-rule SKIP(host): longest writer hold 300.0 ms <= 250 ms"},
		{"gate on, long, one bad hold", true, long, 1, "ret-rule FAIL: longest writer hold 300.0 ms <= 250 ms; 1 " + what},
		{"gate on, short", true, short, 0, "ret-rule PASS: longest writer hold 40.0 ms <= 250 ms"},
	} {
		if got := floodLongestRule(c.gateOn, "writer hold", c.d, c.bad, what); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	for _, gateOn := range []bool{false, true} {
		now := time.Now()
		tr := &holdTrace{passOpen: true, passKind: kindTruncate, passAt: now.Add(-long), st: &loadStats{}}
		tr.endPass(now)
		rules := floodLongestRules(gateOn, 0, tr)
		if !strings.HasPrefix(rules[0], "ret-rule FAIL: longest writer hold ") || !strings.HasSuffix(rules[0], "; 1 "+what) {
			t.Errorf("gate %t: TRUNCATE rule line %q, want a FAIL with a count of 1", gateOn, rules[0])
		}
		if !strings.HasPrefix(rules[1], "ret-rule PASS: longest pass 0.0 ms") {
			t.Errorf("gate %t: pass rule line %q, want PASS", gateOn, rules[1])
		}
		if got, want := over250Line(tr), "ret-over250 statement=0 commit-no-page=0 pass=0 truncate=1"; got != want {
			t.Errorf("gate %t: got %q, want %q", gateOn, got, want)
		}
	}
}

// TestTP15HoldKindClassifier checks the kind of a hold over 250 ms (T-P-15).
// It has one input of each kind, and the ties and the page cases.
func TestTP15HoldKindClassifier(t *testing.T) {
	const s = time.Second
	for _, c := range []struct {
		name                     string
		body, commit, bcom, rest time.Duration
		chunkMoved, batchMoved   bool
		want                     int
	}{
		{"long body", 3 * s, s, 0, s, false, false, holdStatement},
		{"long rest", s, s, 0, 3 * s, false, false, holdStatement},
		{"chunk commit, no page", s, 3 * s, 0, s, false, false, holdCommitNoPage},
		{"chunk commit, pages", s, 3 * s, 0, s, true, false, holdStatement},
		{"batch commit, no page", s, s, 3 * s, s, true, false, holdCommitNoPage},
		{"batch commit, pages", s, s, 3 * s, s, false, true, holdStatement},
		{"tie of body and commit", 3 * s, 3 * s, 0, 0, false, false, holdStatement},
	} {
		if got := classifyHold(c.body, c.commit, c.bcom, c.rest, c.chunkMoved, c.batchMoved); got != c.want {
			t.Errorf("%s: kind %s, want %s", c.name, holdKindNames[got], holdKindNames[c.want])
		}
	}
}
