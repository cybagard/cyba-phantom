package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
	"github.com/cybagard/cyba-phantom/internal/tlog/verifier"
)

const retireOrigin = "test/origin" // the tlog.origin of validBody

// The fixed stderr lines, as full text. A test compares with this text.
// It does not compare with the constant of the command.
// So a change of the text fails a test.
const (
	wantNotOwner = "phantom: key retire: run as the owner of the state directory"
	wantState    = "phantom: key retire: the state directory cannot be opened"
	wantRuns     = "phantom: key retire: a sensor runs on this state directory"
	wantLock     = "phantom: key retire: the store lock cannot be taken"
	wantOrigin   = "phantom: key retire: a part names another origin;" +
		" set tlog.origin back to the old origin first"
	wantPart = "phantom: key retire: a key part or the signer state" +
		" cannot be read"
	wantKeysSync = "phantom: key retire: keys/ cannot be synced;" +
		" retired/pending stays"
)

// retireFx is one state directory and one config file for a retire run.
type retireFx struct {
	t    *testing.T
	dir  string
	cfg  string
	code int
	env  []string
	out  strings.Builder
	err  strings.Builder
}

// newRetireFx makes a state directory of mode 0700 with a store.lock.
// A refused run then shows no change at all. It fixes the clock.
func newRetireFx(t *testing.T) *retireFx {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := &retireFx{t: t, dir: dir, cfg: writeFile(t, validBody(t))}
	f.put(lockName, nil, 0o600)
	oldNow, oldEUID := retireNow, retireEUID
	t.Cleanup(func() { retireNow, retireEUID = oldNow, oldEUID })
	retireNow = func() time.Time { return time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC) }
	return f
}

// put writes the file below the state directory with the exact mode.
func (f *retireFx) put(name string, data []byte, mode os.FileMode) {
	f.t.Helper()
	p := filepath.Join(f.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		f.t.Fatal(err)
	}
}

// key writes the key file and returns its text and the public key text.
func (f *retireFx) key(origin string) (skey, vkey string) {
	f.t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		f.t.Fatal(err)
	}
	f.put("keys/checkpoint.key", []byte(skey), 0o600)
	return skey, vkey
}

// run runs the retire and keeps the exit code and the two outputs.
func (f *retireFx) run() *retireFx {
	f.t.Helper()
	f.out.Reset()
	f.err.Reset()
	f.code = retire(f.dir, f.cfg, f.env, &f.out, &f.err)
	return f
}

// snapshot returns the name, type, mode, size and bytes of each entry. With
// times, it also has the mtime.
func snapshot(t *testing.T, dir string, times bool) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		var data []byte
		if fi.Mode().IsRegular() {
			if data, err = os.ReadFile(p); err != nil {
				return err
			}
		}
		line := fmt.Sprintf("%s|%v|%d|%x", p, fi.Mode(), fi.Size(), data)
		if times {
			line += "|" + fi.ModTime().String()
		}
		out = append(out, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// exit1 checks exit 1, the fixed line and no stdout.
func (f *retireFx) exit1(line string) {
	f.t.Helper()
	if f.code != 1 || f.err.String() != line+"\n" || f.out.Len() != 0 {
		f.t.Errorf("exit %d, stdout %q, stderr %q; want exit 1 and %q", f.code, f.out.String(), f.err.String(), line)
	}
}

// refused checks exit 1, the fixed line, no stdout and an equal snapshot.
// The caller takes the snapshot before the run, or in a hook before the
// refusal.
func (f *retireFx) refused(before []string, line string) {
	f.t.Helper()
	f.exit1(line)
	if after := snapshot(f.t, f.dir, true); !slices.Equal(before, after) {
		f.t.Errorf("the state directory changed:\nbefore %q\nafter  %q", before, after)
	}
}

// TestTS39_KeyUsage checks each form with "key" that is not the retire form.
// It gives exit 2 and one usage line. The retire form runs.
// A config file named key stays reachable as ./key.
func TestTS39_KeyUsage(t *testing.T) {
	rows := [][]string{
		{"key"}, {"key", "retire"}, {"key", "other", "f.yaml"},
		{"key", "retire", "a.yaml", "b.yaml"}, {"key", "--check", "f.yaml"},
		{"key", "retire", "--check"}, {"key", "retire", "-x"},
		{"key", "-h"}, {"key", "retire", "f.yaml", "--x"}, {"key", "", "f.yaml"},
		{"key", "retire", ""},
	}
	for _, args := range rows {
		var so, se strings.Builder
		if code := run(args, nil, &so, &se); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
		if want := "usage: phantom key retire <config-path>\n"; se.String() != want || so.Len() != 0 {
			t.Errorf("%q: stdout %q, stderr %q; want only %q", args, so.String(), se.String(), want)
		}
	}
	t.Run("the retire form runs", func(t *testing.T) {
		f := newRetireFx(t)
		old := retireRoot
		retireRoot = f.dir
		t.Cleanup(func() { retireRoot = old })
		var so, se strings.Builder
		if code := run([]string{"key", "retire", f.cfg}, nil, &so, &se); code != 0 || se.Len() != 0 || !strings.Contains(so.String(), "old origin: "+retireOrigin) {
			t.Errorf("exit %d, stdout %q, stderr %q", code, so.String(), se.String())
		}
	})
	t.Run("a config file named key", func(t *testing.T) {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "key"), []byte(validBody(t)), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(d)
		var so, se strings.Builder
		env := []string{"CKPT_TOKEN=" + strings.Repeat("t", 32)}
		if code := run([]string{"--check", "./key"}, env, &so, &se); code != 0 || !strings.HasSuffix(so.String(), "phantom: config is valid\n") {
			t.Errorf("exit %d, stdout %q, stderr %q", code, so.String(), se.String())
		}
	})
}

// TestTS39_RetireConfig checks that the retire loads only the paths.
// A config with an unset *_env variable loads, but the full load refuses it.
// A config that does not load gives exit 1 and the error.
func TestTS39_RetireConfig(t *testing.T) {
	f := newRetireFx(t)
	if _, err := config.LoadWith(f.cfg, nil, netFor(true)); err == nil {
		t.Fatal("the full load accepts a config with an unset *_env variable")
	}
	if f.run(); f.code != 0 || f.err.Len() != 0 {
		t.Fatalf("exit %d, stderr %q; want exit 0", f.code, f.err.String())
	}
	f.cfg = filepath.Join(t.TempDir(), "absent.yaml")
	if f.run(); f.code != 1 || f.out.Len() != 0 || f.err.Len() == 0 {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 1 and the error", f.code, f.out.String(), f.err.String())
	}
}

// TestTS39_RetireOwner checks that a user other than the owner is refused.
// This holds for root too. The refused run makes no file.
func TestTS39_RetireOwner(t *testing.T) {
	f := newRetireFx(t)
	if err := os.Remove(filepath.Join(f.dir, lockName)); err != nil {
		t.Fatal(err)
	}
	self := os.Geteuid()
	rows := []struct {
		name  string
		euid  int
		chown int // the owner to set, or -1 for no change
	}{
		{"owner plus one", self + 1, -1},
		{"root and another owner", 0, 4242},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if r.chown >= 0 && self == 0 {
				if err := os.Chown(f.dir, r.chown, -1); err != nil {
					t.Skip("cannot change the owner:", err)
				}
				t.Cleanup(func() {
					if err := os.Chown(f.dir, 0, -1); err != nil {
						t.Error(err)
					}
				})
			}
			retireEUID = func() int { return r.euid }
			before := snapshot(t, f.dir, true)
			f.run().refused(before, wantNotOwner)
			if _, err := os.Lstat(filepath.Join(f.dir, lockName)); err == nil {
				t.Error("store.lock exists after a refused run")
			}
		})
	}
	t.Run("the owner runs", func(t *testing.T) {
		retireEUID = os.Geteuid
		if f.run(); f.code != 0 {
			t.Errorf("exit %d, stderr %q", f.code, f.err.String())
		}
	})
}

// TestTS39_RetireLock checks that a held store lock refuses the run.
// It also checks that the run holds no lock when it ends.
func TestTS39_RetireLock(t *testing.T) {
	f := newRetireFx(t)
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	held, err := lockStore(root)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.dir, true)
	f.run().refused(before, wantRuns)
	held.Close()
	if f.run(); f.code != 0 {
		t.Fatalf("exit %d, stderr %q; want exit 0 with no lock held", f.code, f.err.String())
	}
	again, err := lockStore(root)
	if err != nil {
		t.Fatalf("the lock stays after the run: %v", err)
	}
	again.Close()
}

// TestTS39_RetireLockFault checks that a lock error other than a held lock
// gives its own fixed line and exit 1.
func TestTS39_RetireLockFault(t *testing.T) {
	f := newRetireFx(t)
	if err := os.Chmod(filepath.Join(f.dir, lockName), 0o644); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.dir, true)
	f.run().refused(before, wantLock)
}

// TestTS39_RetireHoldsLockToTheEnd checks that the run holds the store lock to
// its end. A second lock, taken during the printout, must find a sensor run.
func TestTS39_RetireHoldsLockToTheEnd(t *testing.T) {
	f := newRetireFx(t)
	f.key(retireOrigin)
	var called bool
	var lerr error
	retireNow = func() time.Time {
		called = true
		root, err := os.OpenRoot(f.dir)
		if err != nil {
			t.Error(err)
			return time.Time{}
		}
		defer root.Close()
		l, err := lockStore(root)
		if err == nil {
			l.Close()
		}
		lerr = err
		return time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	}
	if f.run(); f.code != 0 {
		t.Fatalf("exit %d, stderr %q", f.code, f.err.String())
	}
	if !called {
		t.Fatal("the run did not read the clock")
	}
	if !errors.Is(lerr, errSensorRuns) {
		t.Errorf("a second lock during the run gave %v; want errSensorRuns", lerr)
	}
}

// TestTS39_RetireState checks the line for a state directory that cannot be
// opened.
func TestTS39_RetireState(t *testing.T) {
	f := newRetireFx(t)
	f.dir = filepath.Join(t.TempDir(), "absent")
	f.run().exit1(wantState)
}

// TestTS39_RetireOrigin checks the three parts of the origin check.
func TestTS39_RetireOrigin(t *testing.T) {
	const other = "other/origin"
	state := func(origin string) []byte { return []byte(origin + "\n0\nAAAA\n") }
	t.Run("a part that names another origin", func(t *testing.T) {
		rows := map[string]func(f *retireFx){
			"key": func(f *retireFx) { f.key(other) },
			"vkey": func(f *retireFx) {
				_, v := f.key(other)
				if err := os.Remove(filepath.Join(f.dir, "keys/checkpoint.key")); err != nil {
					t.Fatal(err)
				}
				f.put("keys/checkpoint.vkey", []byte(v+"\n"), 0o644)
			},
			"vkey of another origin beside a key": func(f *retireFx) {
				f.key(retireOrigin)
				_, v, err := note.GenerateKey(rand.Reader, other)
				if err != nil {
					t.Fatal(err)
				}
				f.put("keys/checkpoint.vkey", []byte(v+"\n"), 0o644)
			},
			"state": func(f *retireFx) { f.put("checkpoint.state", state(other), 0o600) },
		}
		for name, set := range rows {
			t.Run(name, func(t *testing.T) {
				f := newRetireFx(t)
				set(f)
				before := snapshot(t, f.dir, true)
				f.run().refused(before, wantOrigin)
			})
		}
	})
	t.Run("a refusal without store.lock", func(t *testing.T) {
		f := newRetireFx(t)
		if err := os.Remove(filepath.Join(f.dir, lockName)); err != nil {
			t.Fatal(err)
		}
		f.put("checkpoint.state", state(other), 0o600)
		before := snapshot(t, f.dir, false)
		f.run().exit1(wantOrigin)
		after := snapshot(t, f.dir, false)
		// The size of the directory itself can change with a new entry.
		var added []string
		for _, l := range after {
			if !slices.Contains(before, l) && !strings.HasPrefix(l, f.dir+"|") {
				added = append(added, l)
			}
		}
		if len(added) != 1 || !strings.HasPrefix(added[0], filepath.Join(f.dir, lockName)+"|-") ||
			!strings.HasSuffix(added[0], "|0|") || len(after) != len(before)+1 {
			t.Errorf("before %q, after %q; want only an empty store.lock added", before, after)
		}
	})
	t.Run("a part that cannot be read", func(t *testing.T) {
		rows := map[string]func(f *retireFx){
			"key mode": func(f *retireFx) {
				f.key(retireOrigin)
				if err := os.Chmod(filepath.Join(f.dir, "keys/checkpoint.key"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			"key text":  func(f *retireFx) { f.put("keys/checkpoint.key", []byte("bad\n"), 0o600) },
			"vkey text": func(f *retireFx) { f.put("keys/checkpoint.vkey", []byte("bad\n"), 0o644) },
			"vkey CR inside": func(f *retireFx) {
				_, v, err := note.GenerateKey(rand.Reader, retireOrigin)
				if err != nil {
					t.Fatal(err)
				}
				i := len(v) - 4
				f.put("keys/checkpoint.vkey", []byte(v[:i]+"\r"+v[i:]+"\n"), 0o644)
			},
			"state no line":          func(f *retireFx) { f.put("checkpoint.state", []byte("test/origin"), 0o600) },
			"state empty":            func(f *retireFx) { f.put("checkpoint.state", nil, 0o600) },
			"state empty first line": func(f *retireFx) { f.put("checkpoint.state", []byte("\n0\nAAAA\n"), 0o600) },
			"state too large": func(f *retireFx) {
				big := append(state(retireOrigin), make([]byte, verifier.MaxNoteSize)...)
				f.put("checkpoint.state", big, 0o600)
			},
			"state symlink": func(f *retireFx) {
				f.put("real.state", state(retireOrigin), 0o600)
				if err := os.Symlink("real.state", filepath.Join(f.dir, "checkpoint.state")); err != nil {
					t.Fatal(err)
				}
			},
			"keys symlink": func(f *retireFx) {
				f.put("realkeys/x", nil, 0o600)
				if err := os.Symlink("realkeys", filepath.Join(f.dir, "keys")); err != nil {
					t.Fatal(err)
				}
			},
		}
		for name, set := range rows {
			t.Run(name, func(t *testing.T) {
				f := newRetireFx(t)
				set(f)
				before := snapshot(t, f.dir, true)
				f.run().refused(before, wantPart)
			})
		}
	})
	t.Run("a state file that goes away after the check", func(t *testing.T) {
		f := newRetireFx(t)
		f.put("checkpoint.state", state(other), 0o600)
		// The hook removes the file, so the snapshot comes after the removal.
		var before []string
		safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(name string) {
			if name == "checkpoint.state" {
				if err := os.Remove(filepath.Join(f.dir, name)); err != nil {
					t.Error(err)
				}
				before = snapshot(t, f.dir, true)
			}
		}})
		f.run().refused(before, wantPart)
	})
	t.Run("all parts absent", func(t *testing.T) {
		f := newRetireFx(t).run()
		if f.code != 0 || !strings.Contains(f.out.String(), "retired public key: absent\n") {
			t.Errorf("exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
		}
	})
	t.Run("parts with the same origin", func(t *testing.T) {
		f := newRetireFx(t)
		f.key(retireOrigin)
		f.put("checkpoint.state", state(retireOrigin), 0o600)
		if f.run(); f.code != 0 {
			t.Errorf("exit %d, stderr %q", f.code, f.err.String())
		}
	})
	t.Run("the key is absent and the vkey is present", func(t *testing.T) {
		f := newRetireFx(t)
		_, vkey, err := note.GenerateKey(rand.Reader, retireOrigin)
		if err != nil {
			t.Fatal(err)
		}
		f.put("keys/checkpoint.vkey", []byte(vkey+"\n"), 0o644)
		v, err := note.NewVerifier(vkey)
		if err != nil {
			t.Fatal(err)
		}
		f.run()
		want := fmt.Sprintf("retired public key: %s\nretired key hash: %08x\n", vkey, v.KeyHash())
		if f.code != 0 || !strings.Contains(f.out.String(), want) {
			t.Errorf("exit %d, stdout %q; want %q", f.code, f.out.String(), want)
		}
	})
	t.Run("the key is present", func(t *testing.T) {
		f := newRetireFx(t)
		skey, vkey := f.key(retireOrigin)
		s, err := note.NewSigner(skey)
		if err != nil {
			t.Fatal(err)
		}
		f.run()
		want := fmt.Sprintf("retired public key: %s\nretired key hash: %08x\n", vkey, s.KeyHash())
		if f.code != 0 || !strings.Contains(f.out.String(), want) {
			t.Errorf("exit %d, stdout %q; want %q", f.code, f.out.String(), want)
		}
	})
	t.Run("the key and a different vkey of the same origin", func(t *testing.T) {
		f := newRetireFx(t)
		skey, vkey := f.key(retireOrigin)
		_, otherV, err := note.GenerateKey(rand.Reader, retireOrigin)
		if err != nil {
			t.Fatal(err)
		}
		f.put("keys/checkpoint.vkey", []byte(otherV+"\n"), 0o644)
		s, err := note.NewSigner(skey)
		if err != nil {
			t.Fatal(err)
		}
		f.run()
		want := fmt.Sprintf("retired public key: %s\nretired key hash: %08x\n", vkey, s.KeyHash())
		if f.code != 0 || !strings.Contains(f.out.String(), want) || strings.Contains(f.out.String(), otherV) {
			t.Errorf("exit %d, stdout %q; want the derived key %q", f.code, f.out.String(), want)
		}
	})
}

// secretsIn returns what must not be in an output.
// These are the key text, its base64 part and the base64 of its seed.
func secretsIn(skey string) []string {
	out := []string{skey, strings.TrimSpace(skey)}
	if parts := strings.SplitN(strings.TrimSpace(skey), "+", 5); len(parts) == 5 {
		out = append(out, parts[4])
		if raw, err := base64.StdEncoding.DecodeString(parts[4]); err == nil && len(raw) > 1 {
			out = append(out, base64.StdEncoding.EncodeToString(raw[1:]))
		}
	}
	return out
}

// TestTS39_RetirePrintout checks the whole output and the delete-by date.
// The date comes from a fixed clock.
// It also checks that no output has the private key text.
func TestTS39_RetirePrintout(t *testing.T) {
	t.Run("exact output", func(t *testing.T) {
		f := newRetireFx(t)
		skey, vkey := f.key(retireOrigin)
		s, err := note.NewSigner(skey)
		if err != nil {
			t.Fatal(err)
		}
		f.run()
		db, _ := f.rels()
		b := path.Base(db)
		want := "old origin: test/origin\n" +
			"retired public key: " + vkey + "\n" +
			fmt.Sprintf("retired key hash: %08x\n", s.KeyHash()) +
			"retired directory: retired/2026-12-28\n" +
			"absent: store/" + b + "\nabsent: store/" + b + "-wal\n" +
			"absent: store/" + b + "-shm\nabsent: store/" + b + "-journal\n" +
			"absent: tlog\nabsent: checkpoints\n" +
			"absent: checkpoint.state\nabsent: checkpoint.state.tmp\n" +
			"absent: keys/checkpoint.vkey\nremoved: keys/checkpoint.key\n" +
			"absent: writer.stop\n" +
			"set a new tlog.origin before the next start\n" +
			"delete the retired database by: 2027-01-04\n"
		if f.code != 0 || f.out.String() != want || f.err.Len() != 0 {
			t.Errorf("exit %d, stdout %q, stderr %q; want %q", f.code, f.out.String(), f.err.String(), want)
		}
		for _, sec := range secretsIn(skey) {
			if strings.Contains(f.out.String()+f.err.String(), sec) {
				t.Errorf("the output holds %q", sec)
			}
		}
	})
	t.Run("the refusal has no key text", func(t *testing.T) {
		f := newRetireFx(t)
		skey, _ := f.key(retireOrigin)
		f.put("checkpoint.state", []byte("other/origin\n0\nAAAA\n"), 0o600)
		f.run()
		if f.code != 1 {
			t.Fatalf("exit %d, want 1", f.code)
		}
		for _, sec := range secretsIn(skey) {
			if strings.Contains(f.out.String()+f.err.String(), sec) {
				t.Errorf("the output holds %q", sec)
			}
		}
	})
	zone := time.FixedZone("west", -5*3600)
	dates := []struct {
		now  time.Time
		want string
	}{
		{time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC), "2027-01-04"},
		{time.Date(2027, 1, 28, 0, 0, 0, 0, time.UTC), "2027-02-04"},
		{time.Date(2027, 1, 31, 23, 59, 59, 0, time.UTC), "2027-02-07"},
		{time.Date(2026, 4, 25, 0, 0, 0, 0, time.UTC), "2026-05-02"},
		{time.Date(2028, 2, 26, 8, 0, 0, 0, time.UTC), "2028-03-04"},
		{time.Date(2026, 12, 28, 22, 0, 0, 0, zone), "2027-01-05"},
	}
	for _, d := range dates {
		t.Run(d.want, func(t *testing.T) {
			f := newRetireFx(t)
			retireNow = func() time.Time { return d.now }
			f.run()
			if want := "delete the retired database by: " + d.want + "\n"; !strings.Contains(f.out.String(), want) {
				t.Errorf("stdout %q; want the line %q", f.out.String(), want)
			}
		})
	}
}

// TestTS39_RetireNoDatabase checks that the retire does not open the database.
// The file at store.path moves to retired/<date>/store with its bytes and its
// mtime. No -wal, -shm or -journal file appears.
// The temporary files of keys/ stay.
func TestTS39_RetireNoDatabase(t *testing.T) {
	f := newRetireFx(t)
	rel, _ := f.rels()
	// This is a SQLite file header with no valid page.
	db := append([]byte("SQLite format 3\x00"), bytes.Repeat([]byte{7}, 4096)...)
	f.put(rel, db, 0o600)
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(f.dir, rel), old, old); err != nil {
		t.Fatal(err)
	}
	f.key(retireOrigin)
	f.put("keys/checkpoint.key.tmp", []byte("x"), 0o600)
	f.put("keys/checkpoint.vkey.tmp", []byte("y"), 0o644)
	if f.run(); f.code != 0 {
		t.Fatalf("exit %d, stderr %q", f.code, f.err.String())
	}
	// The temporary files of keys/ are not in the move list.
	for _, name := range []string{"keys/checkpoint.key.tmp", "keys/checkpoint.vkey.tmp"} {
		if !f.exists(name) {
			t.Errorf("%s is gone", name)
		}
	}
	target := filepath.Join(f.dir, "retired", retireDay, "store", path.Base(rel))
	fi, err := os.Stat(target)
	if err != nil || !fi.ModTime().Equal(old) {
		t.Errorf("the database file: %v, %v; want the old mtime", fi, err)
	}
	if got := f.read("retired/" + retireDay + "/store/" + path.Base(rel)); got != string(db) {
		t.Error("the database bytes changed")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		for _, p := range []string{rel + suffix, "retired/" + retireDay + "/store/" + path.Base(rel) + suffix} {
			if f.exists(p) {
				t.Errorf("a %s file appeared", p)
			}
		}
	}
}

// TestTS39_RetireMakesLock checks that a run with no store.lock makes it.
// The only other change is the record in retired/.
func TestTS39_RetireMakesLock(t *testing.T) {
	f := newRetireFx(t)
	if err := os.Remove(filepath.Join(f.dir, lockName)); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.dir, false)
	if f.run(); f.code != 0 {
		t.Fatalf("exit %d, stderr %q", f.code, f.err.String())
	}
	var added []string
	for _, l := range snapshot(t, f.dir, false) {
		if !slices.Contains(before, l) && !strings.HasPrefix(l, f.dir+"|") &&
			!strings.HasPrefix(l, filepath.Join(f.dir, "retired")) {
			added = append(added, l)
		}
	}
	if len(added) != 1 || !strings.HasPrefix(added[0], filepath.Join(f.dir, lockName)+"|") {
		t.Errorf("added %q; want only store.lock outside retired/", added)
	}
}
