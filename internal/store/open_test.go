package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"modernc.org/sqlite"
)

// newState makes a state directory and a sibling directory outside it. It
// returns the root, the state directory (symlinks resolved), and the outside
// directory.
func newState(t *testing.T) (*os.Root, string, string) {
	t.Helper()
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, outside := filepath.Join(top, "state"), filepath.Join(top, "outside")
	for _, d := range []string{state, outside} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, state, outside
}

func mustOpen(t *testing.T, root *os.Root, rel string) *sql.DB {
	t.Helper()
	db, err := Open(root, rel, Options{})
	if err != nil {
		t.Fatalf("open %s: %v", rel, err)
	}
	return db
}

// setHook sets a test hook and restores the old value at the end of the test.
func setHook[T any](t *testing.T, hook *T, v T) {
	t.Helper()
	old := *hook
	*hook = v
	t.Cleanup(func() { *hook = old })
}

// snapshot returns the type, mode, size and mtime of each entry below dir, and
// the content of each regular file. It does not follow a link.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var sb strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(&sb, "%s %v %d", p, fi.Mode(), fi.Size())
		if !fi.IsDir() {
			fmt.Fprintf(&sb, " %d", fi.ModTime().UnixNano())
		}
		if fi.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			fmt.Fprintf(&sb, " %x", b)
			if err != nil {
				return err
			}
		}
		sb.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

// wantRule checks that err is an *Error with the given name and rule, and that
// its text has no driver text and no connection string.
func wantRule(t *testing.T, err error, name, rule string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Name != name || e.Rule != rule || errors.Unwrap(err) != nil {
		t.Fatalf("want %q %q, got %v", name, rule, err)
	}
	for _, s := range []string{"sql", "_pragma", "_defensive", "_txlock", "?", "#", "file:"} {
		if strings.Contains(strings.ToLower(err.Error()), s) {
			t.Fatalf("error text %q has %q", err, s)
		}
	}
}

// T-S-15: a path part outside the permitted set, a reserved path, and a path
// that is empty, absolute, unclean or has a .. part are refused before anything
// is made or opened. A path with ? or # never reaches the driver.
func TestTS15RefusedPathsOpenNothing(t *testing.T) {
	opt := Options{Reserved: []string{"tlog", "certs", "bundle"}}
	cases := []struct{ rel, rule string }{
		{"", rulePathForm}, {"/etc/x.db", rulePathForm}, {"a/../x.db", rulePathForm},
		{"../x.db", rulePathForm}, {"..", rulePathForm}, {".", rulePathForm},
		{"./x.db", rulePathForm}, {"a//x.db", rulePathForm}, {"x.db/", rulePathForm},
		{"a b.db", ruleChars}, {"x?y.db", ruleChars}, {"x#y.db", ruleChars},
		{"x?_pragma=synchronous(OFF)", ruleChars}, {"x%41.db", ruleChars},
		{"x\ny.db", ruleChars}, {"é.db", ruleChars}, {"x:y", ruleChars}, {`x\y.db`, ruleChars},
		{"checkpoint.state", ruleReserved}, {"checkpoint.state.tmp", ruleReserved},
		{"writer.stop", ruleReserved},
		{"store.lock", ruleReserved}, {"store.lock/x", ruleReserved},
		{"STORE.LOCK", ruleReserved}, {"Store.Lock/x", ruleReserved},
		{"tlog", ruleReserved}, {"tlog/events.db", ruleReserved},
		{"keys/events.db", ruleReserved}, {"checkpoints/events.db", ruleReserved},
		{"certs/events.db", ruleReserved}, {"bundle/x/events.db", ruleReserved},
		// Open also refuses a reserved path in another case of ASCII letters.
		{"Keys/events.db", ruleReserved}, {"KEYS", ruleReserved},
		{"CHECKPOINTS/events.db", ruleReserved}, {"WRITER.STOP", ruleReserved},
		{"Checkpoint.State", ruleReserved}, {"checkpoint.STATE.tmp", ruleReserved},
		{"TLOG/events.db", ruleReserved}, {"Bundle/x/events.db", ruleReserved},
		{"CERTS", ruleReserved}, {"cErTs/x/events.db", ruleReserved},
		{"retired", ruleReserved}, {"retired/events.db", ruleReserved},
		{"Retired/e.db", ruleReserved}, {"RETIRED", ruleReserved},
		{"rEtIrEd/x/events.db", ruleReserved},
	}
	root, state, outside := newState(t)
	before := snapshot(t, state) + snapshot(t, outside)
	// Every byte outside the permitted set, and some multi-byte characters.
	for b := 0; b < 256; b++ {
		if c := byte(b); c == '/' || c == '.' || c == '_' || c == '-' ||
			c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			continue
		}
		rel, rule := "x"+string([]byte{byte(b)})+"y.db", ruleChars
		if !fs.ValidPath(rel) { // for example, a byte that is not valid UTF-8
			rule = rulePathForm
		}
		cases = append(cases, struct{ rel, rule string }{rel, rule})
	}
	for _, r := range []string{"é", "日", "\U0000202e", "\U0001F600"} {
		cases = append(cases, struct{ rel, rule string }{"x" + r + ".db", ruleChars})
	}
	for _, c := range cases {
		db, err := Open(root, c.rel, opt)
		if db != nil {
			db.Close()
		}
		wantRule(t, err, "store.path", c.rule)
	}
	if snapshot(t, state)+snapshot(t, outside) != before {
		t.Fatal("a refused open changed a file")
	}

	// A reserved directory that is not a clean relative path is refused too.
	_, err := Open(root, "events.db", Options{Reserved: []string{"/abs"}})
	wantRule(t, err, "reserved directory", rulePathForm)
	// "." as a reserved directory is the state directory: nothing is allowed.
	_, err = Open(root, "events.db", Options{Reserved: []string{"."}})
	wantRule(t, err, "store.path", ruleReserved)
	// An entry in upper case matches a path in lower case.
	_, err = Open(root, "tlog/events.db", Options{Reserved: []string{"TLOG"}})
	wantRule(t, err, "store.path", ruleReserved)
	// The letter Z folds too: it is the last letter of the range.
	_, err = Open(root, "zone/events.db", Options{Reserved: []string{"ZONE"}})
	wantRule(t, err, "store.path", ruleReserved)
	// A reserved entry with U+212A (Kelvin sign) is refused for its characters.
	_, err = Open(root, "kibana/events.db", Options{Reserved: []string{"\xe2\x84\xaaibana"}})
	wantRule(t, err, "reserved directory", ruleChars)
	// A name that only starts like the fixed directory retired is not reserved.
	_, err = Open(root, "retired2/events.db", opt)
	wantRule(t, err, "retired2", ruleParent)
	// A name that only starts like a reserved directory is allowed by the path
	// rules; the parent check then refuses it because it does not exist.
	_, err = Open(root, "tlog2/events.db", opt)
	wantRule(t, err, "tlog2", ruleParent)
	// The edge bytes Z, 0 and 9 pass the path rules.
	_, err = Open(root, "Z09/events.db", opt)
	wantRule(t, err, "Z09", ruleParent)
}

// T-S-15: Open refuses a reserved directory with a byte outside the permitted
// set as "reserved directory". It does so before any compare, and also when
// store.path does not match the entry. No file changes. The rule is ruleChars,
// or rulePathForm where fs.ValidPath refuses the entry first.
func TestTS15ReservedDirectoryCharsAreRefused(t *testing.T) {
	root, state, outside := newState(t)
	before := snapshot(t, state) + snapshot(t, outside)
	type refusal struct{ entry, rule string }
	var cases []refusal
	for b := 0; b < 256; b++ {
		if c := byte(b); c == '/' || c == '.' || c == '_' || c == '-' ||
			c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			continue
		}
		// The byte is in a one-part entry and in the second part of another.
		bs := string([]byte{byte(b)})
		for _, e := range []string{"x" + bs + "y", "bundle/x" + bs} {
			rule := ruleChars
			if !fs.ValidPath(e) { // for example, a byte that is not valid UTF-8
				rule = rulePathForm
			}
			cases = append(cases, refusal{e, rule})
		}
	}
	// U+017F (long s) and U+212A (Kelvin sign) fold to ASCII letters.
	for _, e := range []string{"tlo\xc5\xbf", "\xe2\x84\xaaibana", "bundle/\xe2\x84\xaa"} {
		cases = append(cases, refusal{e, ruleChars})
	}
	for _, c := range cases {
		for _, rel := range []string{"events.db", "x/events.db"} {
			db, err := Open(root, rel, Options{Reserved: []string{c.entry}})
			if db != nil {
				db.Close()
			}
			wantRule(t, err, "reserved directory", c.rule)
		}
	}
	// The check comes before the compares: a good entry that matches store.path
	// does not hide a bad entry after it.
	for _, res := range [][]string{{"tlog", "x+"}, {".", "x+"}, {"TLOG", "tlo\xc5\xbf"}} {
		_, err := Open(root, "tlog/events.db", Options{Reserved: res})
		wantRule(t, err, "reserved directory", ruleChars)
	}
	if snapshot(t, state)+snapshot(t, outside) != before {
		t.Fatal("a refused open changed a file")
	}

	// The edge bytes and a two-part entry pass the character rule.
	for _, e := range []string{"A", "Z", "a", "z", "0", "9", "_", "-", ".x", "bundle/x", "A.z_0-9/Z9"} {
		_, err := Open(root, "Z09/events.db", Options{Reserved: []string{e}})
		wantRule(t, err, "Z09", ruleParent)
	}
}

// T-S-15: Open resolves a symlink part of the state directory path. The driver
// opens the resolved path, and the location check accepts it.
func TestTS15StatePathWithSymlinkIsResolved(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, link := filepath.Join(top, "state"), filepath.Join(top, "link")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("state", link); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(link)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	db := mustOpen(t, root, "events.db")
	defer db.Close()
	var seq int
	var name, file string
	if err := db.QueryRow("PRAGMA database_list").Scan(&seq, &name, &file); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(state, "events.db"); name != "main" || file != want {
		t.Fatalf("database_list gives %q %q, want main %q", name, file, want)
	}
}

// T-S-15: a state directory path with ? or # would reach the driver as a
// parameter, so it is refused.
func TestTS15StatePathWithQuestionMarkIsRefused(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "st?ate")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	_, err = Open(root, "events.db", Options{})
	wantRule(t, err, "state directory", ruleStateChars)
}

// T-S-15: a parent that is missing is an error, and Open makes no directory.
func TestTS15MissingParentIsAnError(t *testing.T) {
	root, state, _ := newState(t)
	before := snapshot(t, state)
	_, err := Open(root, "a/b/events.db", Options{})
	wantRule(t, err, "a", ruleParent)
	if snapshot(t, state) != before {
		t.Fatal("open made a directory")
	}
}

// T-S-15: the connection string is fixed text and the checked path.
func TestTS15ConnectionStringIsFixedText(t *testing.T) {
	const want = "/s/events.db?_defensive=1&_txlock=immediate" +
		"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-8000)" +
		"&_pragma=temp_store(MEMORY)&_pragma=mmap_size(0)&_pragma=foreign_keys(OFF)" +
		"&_pragma=busy_timeout(5000)&_pragma=journal_size_limit(67108864)&_pragma=trusted_schema(OFF)" +
		"&_pragma=secure_delete(ON)"
	if got := dsn("/s/events.db", false); got != want {
		t.Fatalf("got %s", got)
	}
	// A file that Open made gets auto_vacuum before journal_mode(WAL).
	const first = "?_defensive=1&_txlock=immediate&_pragma=auto_vacuum(INCREMENTAL)&_pragma=journal_mode(WAL)"
	if !strings.Contains(dsn("/s/events.db", true), first) {
		t.Fatal("auto_vacuum is not first")
	}
}

// sqliteCode returns the primary result code of a driver error, or 0.
func sqliteCode(err error) int {
	var se *sqlite.Error
	if errors.As(err, &se) {
		return se.Code() & 0xff
	}
	return 0
}

// T-S-15: defensive mode refuses a write to sqlite_schema, also after
// PRAGMA writable_schema=ON. The schema row does not change.
func TestTS15DefensiveModeRefusesSchemaWrite(t *testing.T) {
	root, _, _ := newState(t)
	db := mustOpen(t, root, "events.db")
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	const read = "SELECT sql FROM sqlite_schema WHERE name = 't'"
	var before string
	if err := db.QueryRow(read).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA writable_schema=ON"); err != nil {
		t.Fatal(err)
	}
	_, err := db.Exec("UPDATE sqlite_schema SET sql='CREATE TABLE t (y)' WHERE name = 't'")
	if sqliteCode(err) != 1 { // SQLITE_ERROR
		t.Fatalf("write to sqlite_schema: %v", err)
	}
	var after string
	if err := db.QueryRow(read).Scan(&after); err != nil || after != before {
		t.Fatalf("schema row %q, want %q: %v", after, before, err)
	}
}

// T-S-15: a Begin takes the write lock when it runs, before any statement. A
// second pool for the same file gets SQLITE_BUSY at Begin when its
// busy_timeout is 0.
func TestTS15BeginTakesWriteLockAtOnce(t *testing.T) {
	root, _, _ := newState(t)
	db1 := mustOpen(t, root, "events.db")
	defer db1.Close()
	db2 := mustOpen(t, root, "events.db")
	defer db2.Close()
	if _, err := db2.Exec("PRAGMA busy_timeout=0"); err != nil {
		t.Fatal(err)
	}
	tx1, err := db1.Begin()
	if err != nil {
		t.Fatal(err)
	}
	// The first transaction ends before the pools close. The close of a pool
	// closes a descriptor of the file. That close drops the locks of the
	// process on the file.
	defer tx1.Rollback()
	tx2, err := db2.Begin()
	if err == nil {
		tx2.Rollback()
	}
	if sqliteCode(err) != 5 { // SQLITE_BUSY
		t.Fatalf("second Begin: %v", err)
	}
}

// T-S-15, T-U-18: each pragma of 03 reads back its value on each new connection.
// The journal mode is wal. The writer pool has one connection. A file that Open
// made has auto_vacuum 2. This shows that the driver applies the pragmas in
// order.
func TestTS15PragmasReadBackOnNewConnections(t *testing.T) {
	root, state, _ := newState(t)
	db := mustOpen(t, root, "events.db")
	defer db.Close()
	if n := db.Stats().MaxOpenConnections; n != 1 {
		t.Fatalf("pool has %d connections", n)
	}

	// A second pool with the same string, and two connections that are open at
	// the same time, so that the settings do not come from the first connection.
	fresh, err := sql.Open("sqlite", dsn(filepath.Join(state, "events.db"), false))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	want := map[string]string{
		"journal_mode": "wal", "synchronous": "1", "cache_size": "-8000", "temp_store": "2",
		"mmap_size": "0", "foreign_keys": "0", "busy_timeout": "5000",
		"journal_size_limit": "67108864", "trusted_schema": "0", "auto_vacuum": "2",
		"secure_delete": "1", // T-S-33
	}
	for i := 0; i < 2; i++ {
		c, err := fresh.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for name, v := range want {
			var got string
			if err := c.QueryRowContext(context.Background(), "PRAGMA "+name).Scan(&got); err != nil || got != v {
				t.Errorf("connection %d: %s is %q, want %q (%v)", i, name, got, v, err)
			}
		}
	}
}

// T-S-33: the open refuses a connection string where secure_delete reads
// back 0 (OFF) or 2 (FAST).
func TestTS33OpenRefusesSecureDeleteOff(t *testing.T) {
	for _, mode := range []string{"OFF", "FAST"} {
		t.Run(mode, func(t *testing.T) {
			root, _, _ := newState(t)
			setHook(t, &editDSN, func(s string) string {
				return strings.Replace(s, "secure_delete(ON)", "secure_delete("+mode+")", 1)
			})
			_, err := Open(root, "events.db", Options{})
			wantRule(t, err, "events.db", ruleSetting)
		})
	}
}

// T-S-15: the embedded SQLite is 3.54.1. When a new driver version gives a
// new SQLite version, change this value. The pull request that changes
// this value names the sqlite.org CVE check of the new SQLite version.
func TestTS15SQLiteVersion(t *testing.T) {
	root, _, _ := newState(t)
	db := mustOpen(t, root, "events.db")
	defer db.Close()
	var v string
	if err := db.QueryRow("SELECT sqlite_version()").Scan(&v); err != nil || v != "3.54.1" {
		t.Fatalf("version %q: %v", v, err)
	}
}

// T-U-18: the driver has SQLite memory statistics off. With statistics off,
// SQLite enforces no heap limit, so the store sets none. A driver version that
// turns statistics on must come back to the memory budget of the store.
func TestTU18MemoryStatisticsOff(t *testing.T) {
	root, _, _ := newState(t)
	db := mustOpen(t, root, "events.db")
	defer db.Close()
	rows, err := db.Query("PRAGMA compile_options")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var all []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			t.Fatal(err)
		}
		if o == "DEFAULT_MEMSTATUS=0" {
			return
		}
		all = append(all, o)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Fatalf("DEFAULT_MEMSTATUS=0 is not in the compile options: %q", all)
}

// T-U-18: Open sets no heap limit. Both limits read 0 after Open.
func TestTU18OpenSetsNoHeapLimit(t *testing.T) {
	root, _, _ := newState(t)
	db := mustOpen(t, root, "events.db")
	defer db.Close()
	for _, name := range []string{"soft_heap_limit", "hard_heap_limit"} {
		var got int64
		if err := db.QueryRow("PRAGMA " + name).Scan(&got); err != nil || got != 0 {
			t.Errorf("%s is %d, want 0 (%v)", name, got, err)
		}
	}
}

// T-S-15: a file that is not a database is refused. The error has no driver
// text, the file does not change, and a good file opens again.
func TestTS15NotADatabaseGivesFixedErrorClass(t *testing.T) {
	root, state, _ := newState(t)
	file := filepath.Join(state, "events.db")
	if err := os.WriteFile(file, []byte(strings.Repeat("not a database ", 20)), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, state)
	db, err := Open(root, "events.db", Options{})
	if db != nil {
		db.Close()
	}
	wantRule(t, err, "events.db", ruleOpen)
	if want := "store: events.db cannot be opened as a database"; err.Error() != want {
		t.Fatalf("got %q", err)
	}
	if snapshot(t, state) != before {
		t.Fatal("a refused open changed a file")
	}
}

// T-S-15: Open makes a new file and opens an existing file again.
func TestTS15ReopenExistingDatabase(t *testing.T) {
	root, _, _ := newState(t)
	db := mustOpen(t, root, "events.db")
	if _, err := db.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db = mustOpen(t, root, "events.db")
	defer db.Close()
	if _, err := db.Exec("INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
}
