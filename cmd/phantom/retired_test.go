package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plant makes retired/ with mode 0700 below dir and returns its path.
func plant(t *testing.T, dir string) string {
	t.Helper()
	r := filepath.Join(dir, "retired")
	if err := os.Mkdir(r, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r, 0o700); err != nil {
		t.Fatal(err)
	}
	return r
}

// origins writes retired/origins with the mode and the text.
func origins(t *testing.T, r string, mode os.FileMode, text string) {
	t.Helper()
	f := filepath.Join(r, "origins")
	if err := os.WriteFile(f, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, mode); err != nil {
		t.Fatal(err)
	}
}

// T-S-39: a refused start gives a fixed line and opens no log, no store and no
// key. A start with no refusal opens each of them.
func TestTS39_RetiredRefusals(t *testing.T) {
	const orig = "test/origin"
	long := strings.Repeat("a", 129) + "\n"
	rows := []struct {
		name string
		set  func(t *testing.T, root, r string)
		want string // "" means no refusal
	}{
		{"no retired directory", func(t *testing.T, root, r string) { _ = os.Remove(r) }, ""},
		{"empty retired directory", func(*testing.T, string, string) {}, ""},
		{"pending directory", func(t *testing.T, _, r string) {
			if err := os.Mkdir(filepath.Join(r, "pending"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, retiredPendingLine},
		{"pending file", func(t *testing.T, _, r string) {
			if err := os.WriteFile(filepath.Join(r, "pending"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, retiredPendingLine},
		{"pending symlink to the state directory", func(t *testing.T, root, r string) {
			if err := os.Symlink(root, filepath.Join(r, "pending")); err != nil {
				t.Fatal(err)
			}
		}, retiredPendingLine},
		{"pending symlink that dangles", func(t *testing.T, _, r string) {
			if err := os.Symlink("nowhere", filepath.Join(r, "pending")); err != nil {
				t.Fatal(err)
			}
		}, retiredPendingLine},
		{"pending with a good origins file", func(t *testing.T, _, r string) {
			origins(t, r, 0o600, "other\n")
			if err := os.Mkdir(filepath.Join(r, "pending"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, retiredPendingLine},
		{"origin is the only line", func(t *testing.T, _, r string) { origins(t, r, 0o600, orig+"\n") }, retiredOriginLine},
		{"origin is the last line", func(t *testing.T, _, r string) { origins(t, r, 0o600, "a/b\n"+orig+"\n") }, retiredOriginLine},
		{"origin is the first line", func(t *testing.T, _, r string) { origins(t, r, 0o600, orig+"\nz\n") }, retiredOriginLine},
		{"origin is the last line with no LF", func(t *testing.T, _, r string) { origins(t, r, 0o600, "a\n"+orig) }, retiredUnsafeLine},
		{"other origin with no LF", func(t *testing.T, _, r string) { origins(t, r, 0o600, "other") }, retiredUnsafeLine},
		{"empty origins file", func(t *testing.T, _, r string) { origins(t, r, 0o600, "") }, retiredUnsafeLine},
		{"empty line", func(t *testing.T, _, r string) { origins(t, r, 0o600, "a\n\nb\n") }, retiredUnsafeLine},
		{"line with a space", func(t *testing.T, _, r string) { origins(t, r, 0o600, "a b\n") }, retiredUnsafeLine},
		{"line with CR", func(t *testing.T, _, r string) { origins(t, r, 0o600, orig+"\r\n") }, retiredUnsafeLine},
		{"line of 129 bytes", func(t *testing.T, _, r string) { origins(t, r, 0o600, long) }, retiredUnsafeLine},
		{"line of 128 bytes", func(t *testing.T, _, r string) { origins(t, r, 0o600, long[1:]) }, ""},
		{"origins over 64 KiB", func(t *testing.T, _, r string) { origins(t, r, 0o600, strings.Repeat("a\n", 33<<10)) }, retiredUnsafeLine},
		{"origins of exactly 64 KiB", func(t *testing.T, _, r string) { origins(t, r, 0o600, strings.Repeat("a\n", 32<<10)) }, ""},
		{"origins mode 0640", func(t *testing.T, _, r string) { origins(t, r, 0o640, "other\n") }, retiredUnsafeLine},
		{"origins mode 0400", func(t *testing.T, _, r string) { origins(t, r, 0o400, "other\n") }, retiredUnsafeLine},
		{"origins with two links", func(t *testing.T, _, r string) {
			origins(t, r, 0o600, "other\n")
			if err := os.Link(filepath.Join(r, "origins"), filepath.Join(r, "again")); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"origins symlink", func(t *testing.T, _, r string) {
			origins(t, r, 0o600, "other\n")
			if err := os.Rename(filepath.Join(r, "origins"), filepath.Join(r, "real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real", filepath.Join(r, "origins")); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"origins directory", func(t *testing.T, _, r string) {
			if err := os.Mkdir(filepath.Join(r, "origins"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"retired mode 0750", func(t *testing.T, _, r string) {
			if err := os.Chmod(r, 0o750); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"retired mode 0701", func(t *testing.T, _, r string) {
			if err := os.Chmod(r, 0o701); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"retired is a file", func(t *testing.T, _, r string) {
			if err := os.Remove(r); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(r, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"retired symlink to a directory in the state directory", func(t *testing.T, root, r string) {
			if err := os.Rename(r, filepath.Join(root, "inside")); err != nil {
				t.Fatal(err)
			}
			origins(t, filepath.Join(root, "inside"), 0o600, orig+"\n")
			if err := os.Symlink("inside", r); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"retired symlink to the state directory", func(t *testing.T, root, r string) {
			if err := os.Remove(r); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(".", r); err != nil {
				t.Fatal(err)
			}
		}, retiredUnsafeLine},
		{"other origins only", func(t *testing.T, _, r string) { origins(t, r, 0o600, "test/origin2\ntest/orig\nest/origin\n") }, ""},
		{"origin differs by a trailing byte", func(t *testing.T, _, r string) { origins(t, r, 0o600, orig+"x\n") }, ""},
		{"origin differs by a prefix", func(t *testing.T, _, r string) { origins(t, r, 0o600, "x"+orig+"\n") }, ""},
		{"origin differs by case", func(t *testing.T, _, r string) { origins(t, r, 0o600, "Test/origin\n") }, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			p := testParams(t, "events.db")
			row.set(t, p.Root, plant(t, p.Root))
			before := listing(t, p.Root)
			var o opens
			s, _ := launch(t, p, o.deps())
			if got := s.refusal(); got != row.want {
				t.Fatalf("refusal = %q, want %q", got, row.want)
			}
			if row.want == "" {
				if o.log != 1 || o.store != 1 || s.log == nil || s.db == nil {
					t.Errorf("opens %+v; want the log and the store open", o)
				}
				return
			}
			if o != (opens{}) || s.log != nil || s.db != nil || s.writer != nil || s.Healthy() {
				t.Errorf("opens %+v; want nothing opened", o)
			}
			s.Stop()
			// The lock file is the one file that a refused start makes.
			after := strings.Replace(listing(t, p.Root), "store.lock -rw------- 0\n", "", 1)
			if after != before {
				t.Errorf("state directory changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			for _, bad := range []string{"keys", "tlog", "events.db", "checkpoint.state"} {
				if _, err := os.Lstat(filepath.Join(p.Root, bad)); err == nil {
					t.Errorf("%s exists after a refused start", bad)
				}
			}
		})
	}
}

// T-S-39: a retired directory or an origins file of another owner refuses
// the start. The test needs root, because only root can change an owner.
func TestTS39_RetiredOtherOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the test must run as root to change an owner")
	}
	const other = 65534
	rows := []struct {
		name string
		set  func(t *testing.T, r string)
	}{
		{"retired directory", func(t *testing.T, r string) {
			if err := os.Chown(r, other, other); err != nil {
				t.Fatal(err)
			}
		}},
		{"origins file", func(t *testing.T, r string) {
			origins(t, r, 0o600, "elsewhere\n")
			if err := os.Chown(filepath.Join(r, "origins"), other, other); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			p := testParams(t, "events.db")
			row.set(t, plant(t, p.Root))
			var o opens
			s, _ := launch(t, p, o.deps())
			if got := s.refusal(); got != retiredUnsafeLine {
				t.Fatalf("refusal = %q, want %q", got, retiredUnsafeLine)
			}
			if o != (opens{}) || s.log != nil || s.db != nil || s.writer != nil {
				t.Errorf("opens %+v; want nothing opened", o)
			}
		})
	}
}
