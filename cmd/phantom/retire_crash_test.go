package main

import (
	"crypto/rand"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
	"github.com/cybagard/cyba-phantom/internal/tlog"
)

const (
	wantDoneSync = "phantom: key retire: a directory of a done move cannot be" +
		" synced; retired/pending stays"
	wantPubLine = "phantom: key retire: the public key cannot be written to" +
		" retired/pending; the key and retired/pending stay"
	wantPendingStart = "phantom: a retire is pending; run phantom key retire again"
	wantRetiredStart = "phantom: tlog.origin is retired; set a new tlog.origin"
)

// stepper is the Step hook of a crash run. It counts the steps and keeps their
// names. It stops the run at step stop, as a crash does. Stop 0 is no stop.
// That step and each later step give Crash, so the run does nothing more.
// Before each step, it checks the directories made since the last step.
// At most one can be new, and then the step must be a directory sync. It does
// not check which directory the sync is for. The field off ends the hook for
// the next run.
type stepper struct {
	t     *testing.T
	f     *retireFx
	stop  int
	n     int
	dead  bool
	off   bool
	steps []string
	dirs  map[uint64]bool // the inodes of the directories seen
}

func newStepper(t *testing.T, f *retireFx, stop int) *stepper {
	s := &stepper{t: t, f: f, stop: stop, dirs: map[uint64]bool{}}
	s.newDirs()
	safefiletest.Set(t, safefiletest.Hooks{Step: s.step})
	return s
}

// newDirs gives the number of directories below the state directory that were
// not there at the last call. A directory is known by its inode, so a rename
// is not a new directory.
func (s *stepper) newDirs() int {
	n := 0
	err := filepath.WalkDir(s.f.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if ino := fi.Sys().(*syscall.Stat_t).Ino; !s.dirs[ino] {
			s.dirs[ino] = true
			n++
		}
		return nil
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return n
}

func (s *stepper) step(step, name string) error {
	if s.off || s.dead {
		if s.dead && !s.off {
			return safefiletest.Crash
		}
		return nil
	}
	s.n++
	s.steps = append(s.steps, step+" "+name)
	// One new directory is allowed, and the step after it must sync a
	// directory. Without that sync, a crash loses the entry of the directory.
	switch n := s.newDirs(); {
	case n > 1:
		s.t.Errorf("step %d (%s %s): %d directories made with no sync between", s.n, step, name, n)
	case n == 1 && step != "dirsync":
		s.t.Errorf("step %d (%s %s): a directory is made and the next step is no sync", s.n, step, name)
	}
	if s.n == s.stop {
		s.dead = true
		return safefiletest.Crash
	}
	return nil
}

// tree gives the entries below the state directory with the mode and the
// bytes, and with no time. A crash can leave the temporary name of the public
// key file. That name is not an entry of the end state, so tree skips it.
func (f *retireFx) tree() []string {
	f.t.Helper()
	var out []string
	for _, l := range snapshot(f.t, f.dir, false) {
		l = strings.TrimPrefix(l, f.dir)
		if p, _, _ := strings.Cut(l, "|"); !strings.HasSuffix(p, "/keys/checkpoint.vkey.tmp") {
			out = append(out, l)
		}
	}
	return out
}

// crashStates are the two states of the matrix, with the key of the test.
func crashStates(t *testing.T) map[string]func(*testing.T) *retireFx {
	skey, vkey, err := note.GenerateKey(rand.Reader, retireOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]func(*testing.T) *retireFx{
		"full": func(t *testing.T) *retireFx {
			f := newRetireFx(t)
			f.fill()
			f.put("keys/checkpoint.key", []byte(skey), 0o600)
			f.put("keys/checkpoint.vkey", []byte(vkey+"\n"), 0o644)
			return f
		},
		"key only": func(t *testing.T) *retireFx {
			f := newRetireFx(t)
			f.put("keys/checkpoint.key", []byte(skey), 0o600)
			return f
		},
	}
}

// startOf gives the parameters of a real start on the state directory of f.
func (f *retireFx) startOf(origin string) startParams {
	db, tl := f.rels()
	return startParams{Root: f.dir, StorePath: db, TlogDir: tl, Origin: origin, Interval: time.Hour,
		BodyPrefix: true, IPDays: 7, RawDays: 30, EventsDays: 90, MaxBytes: 1 << 30}
}

// refusesStart checks a start through the real start path. It must refuse with
// the fixed line. It must open no log, no store and no key. It changes no file.
func (f *retireFx) refusesStart(origin, want string) {
	f.t.Helper()
	before := f.tree()
	var o opens
	s, _ := launch(f.t, f.startOf(origin), o.deps())
	if got := s.refusal(); got != want {
		f.t.Errorf("start refusal %q, want %q", got, want)
	}
	if o != (opens{}) || s.log != nil || s.db != nil || s.writer != nil || s.Healthy() {
		f.t.Errorf("opens %+v; want nothing opened", o)
	}
	s.Stop()
	if after := f.tree(); !slices.Equal(before, after) {
		f.t.Errorf("a refused start changed the state directory:\n%q\n%q", before, after)
	}
}

// endOut makes the printout of two runs comparable. A run that resumes after
// the key removal prints "absent" for the key. The run with no stop prints
// "removed". A key-only state gets the public key file in retired/pending at
// the key step. A resume then prints "moved" for that file. The run with no
// stop printed "absent".
func endOut(s string) string {
	s = strings.Replace(s, "removed: keys/checkpoint.key", "absent: keys/checkpoint.key", 1)
	return strings.Replace(s, "moved: keys/checkpoint.vkey", "absent: keys/checkpoint.vkey", 1)
}

// TestTS39_RetireCrashMatrix stops the retire at each step, as a crash does.
// It runs on the full state and on a state with the key only. After each stop,
// a start refuses when retired/pending exists. It also refuses when the origin
// is in retired/origins. The next run with no stop completes. It gives the end
// state and the printout of the run with no stop. After the last rename, it
// gives the line of a done retire.
//
// Before retired/pending exists, nothing has moved. A start does not refuse
// there: retired/ with no origins and no pending is a state with no retire.
// The hook also checks each directory that the retire makes. A step that is
// not a sync must not follow the make of a directory at once. This covers
// retired/, retired/pending, the directories of the moves, and the directory
// of the public key file.
func TestTS39_RetireCrashMatrix(t *testing.T) {
	for name, build := range crashStates(t) {
		t.Run(name, func(t *testing.T) {
			var wantTree, steps []string
			var wantOut string
			// The hook of this run ends with the subtest.
			t.Run("no stop", func(t *testing.T) {
				ref := build(t)
				base := newStepper(t, ref, 0)
				ref.run()
				if ref.code != 0 || ref.err.Len() != 0 {
					t.Fatalf("run with no stop: exit %d, stderr %q", ref.code, ref.err.String())
				}
				wantTree, wantOut, steps = ref.tree(), endOut(ref.out.String()), base.steps
			})
			if len(steps) < 20 {
				t.Fatalf("%d steps in a run: the matrix is too small", len(steps))
			}
			for k := 1; k <= len(steps); k++ {
				t.Run(fmt.Sprintf("%03d %s", k, steps[k-1]), func(t *testing.T) {
					f := build(t)
					init := f.tree()
					st := newStepper(t, f, k)
					f.run()
					st.off = true
					if f.code != 1 || f.out.Len() != 0 {
						t.Fatalf("stopped run: exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
					}
					_, perr := os.Lstat(filepath.Join(f.dir, "retired/pending"))
					data, _ := os.ReadFile(filepath.Join(f.dir, "retired/origins"))
					done := slices.Contains(strings.Split(string(data), "\n"), retireOrigin)
					switch {
					case perr == nil:
						f.refusesStart(retireOrigin, wantPendingStart)
					case done:
						f.refusesStart(retireOrigin, wantRetiredStart)
					default:
						// Nothing moved. The start has no refusal here.
						var rest []string
						for _, l := range f.tree() {
							if !strings.HasPrefix(l, "/retired") {
								rest = append(rest, l)
							}
						}
						var before []string
						for _, l := range init {
							if !strings.HasPrefix(l, "/retired") {
								before = append(before, l)
							}
						}
						if !slices.Equal(rest, before) {
							t.Errorf("an entry moved before retired/pending was made:\n%q\n%q", before, rest)
						}
						root, err := os.OpenRoot(f.dir)
						if err != nil {
							t.Fatal(err)
						}
						defer root.Close()
						if line := checkRetired(root, retireOrigin); line != "" {
							t.Errorf("start refusal %q, want none", line)
						}
					}
					f.run()
					if perr != nil && done {
						f.exit1(wantRecDone)
					} else if f.code != 0 || f.err.Len() != 0 || endOut(f.out.String()) != wantOut {
						t.Fatalf("next run: exit %d, stderr %q, stdout %q; want stdout %q", f.code, f.err.String(), f.out.String(), wantOut)
					}
					if got := f.tree(); !slices.Equal(got, wantTree) {
						t.Errorf("the end state differs:\n%q\n%q", got, wantTree)
					}
					f.refusesStart(retireOrigin, wantRetiredStart)
				})
			}
		})
	}
}

// stepIndex gives the number of the first step that ends with suffix, or 0.
func stepIndex(steps []string, suffix string) int {
	for i, s := range steps {
		if strings.HasSuffix(s, suffix) {
			return i + 1
		}
	}
	return 0
}

// TestTS39_RetireOriginsBeforeRetireTxt stops the retire at each step. The
// state has no part that names an origin, and it has one entry to move. The
// retire adds the origin to retired/origins before it writes retire.txt.
// After each stop, the test looks at the state. When retire.txt is there or
// retired/pending/store is there, the old origin must be in retired/origins.
// A resume with a changed origin cannot lose the old origin. A start with the
// old origin then refuses. A stop before the origins write leaves no line for
// the old origin, no retire.txt and no moved entry. Then no record names the
// old origin, so the resume loses nothing.
func TestTS39_RetireOriginsBeforeRetireTxt(t *testing.T) {
	build := func(t *testing.T) *retireFx {
		f := newRetireFx(t)
		db, _ := f.rels()
		f.put(db, []byte("db"), 0o600)
		return f
	}
	var steps []string
	t.Run("no stop", func(t *testing.T) {
		f := build(t)
		base := newStepper(t, f, 0)
		if f.run(); f.code != 0 {
			t.Fatalf("run with no stop: exit %d, stderr %q", f.code, f.err.String())
		}
		steps = base.steps
	})
	origins := stepIndex(steps, "rename origins.tmp")
	txt := stepIndex(steps, " retire.txt.tmp")
	if origins == 0 || txt == 0 || origins > txt {
		t.Errorf("origins write at step %d, retire.txt at step %d; want origins first", origins, txt)
	}
	for k := 1; k <= len(steps); k++ {
		t.Run(fmt.Sprintf("%03d %s", k, steps[k-1]), func(t *testing.T) {
			f := build(t)
			st := newStepper(t, f, k)
			f.run()
			st.off = true
			if f.code != 1 || f.out.Len() != 0 {
				t.Fatalf("stopped run: exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
			}
			data, _ := os.ReadFile(filepath.Join(f.dir, "retired/origins"))
			has := slices.Contains(strings.Split(string(data), "\n"), retireOrigin)
			// A record names the old origin: retire.txt,
			// retired/pending/store or retired/<date> is there.
			named := f.exists("retired/pending/retire.txt") || f.exists("retired/pending/store") ||
				f.exists("retired/"+retireDay)
			if named && !has {
				t.Fatalf("a record names the origin, but retired/origins is %q", data)
			}
			if k <= origins && has {
				t.Fatalf("stop before the origins write, but retired/origins is %q", data)
			}
			if !f.exists("retired/pending") {
				if has {
					// The last rename is done.
					if !f.exists("retired/" + retireDay) {
						t.Fatalf("origins has the old origin, but there is no retired/pending and no retired/%s", retireDay)
					}
					f.refusesStart(retireOrigin, wantRetiredStart)
				}
				return
			}
			f.refusesStart(retireOrigin, wantPendingStart)
			f.cfg = writeFile(t, strings.Replace(validBody(t), "origin: test/origin", "origin: second/origin", 1))
			if f.run(); f.code != 0 || f.err.Len() != 0 {
				t.Fatalf("resume: exit %d, stderr %q", f.code, f.err.String())
			}
			got := f.read("retired/origins")
			if !slices.Contains(strings.Split(got, "\n"), "second/origin") {
				t.Errorf("retired/origins after the resume has no second/origin: %q", got)
			}
			if has {
				if !strings.HasPrefix(got, retireOrigin+"\n") {
					t.Errorf("retired/origins after the resume: %q", got)
				}
				f.refusesStart(retireOrigin, wantRetiredStart)
			} else if got != "second/origin\n" {
				// The accepted case: before the origins write, no record
				// names the old origin, so the resume loses nothing.
				t.Errorf("retired/origins after the resume: %q, want only second/origin", got)
			}
		})
	}
}

// TestTS39_RetireSyncAfterRename checks a failed sync after the last rename. It
// is no crash: the run gives exit 1 with the directory line, and retired/<date>
// is there. The next run gives the line of a done retire. A start with the old
// origin refuses.
func TestTS39_RetireSyncAfterRename(t *testing.T) {
	f := crashStates(t)["full"](t)
	renamed := false
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		switch {
		case step == "rename" && name == "pending":
			renamed = true
		case step == "sync" && renamed:
			return fmt.Errorf("sync fails")
		}
		return nil
	}})
	f.run().exit1(wantRecDir)
	if !renamed || f.exists("retired/pending") || !f.exists("retired/"+retireDay+"/retire.txt") {
		t.Fatalf("renamed %v; want retired/%s and no pending", renamed, retireDay)
	}
	f.run().exit1(wantRecDone)
	for _, name := range []string{"keys/checkpoint.key", "checkpoint.state", "writer.stop"} {
		if f.exists(name) || !strings.HasPrefix(name, "keys") && !f.exists("retired/"+retireDay+"/"+name) {
			t.Errorf("%s is not moved or removed", name)
		}
	}
	f.refusesStart(retireOrigin, wantRetiredStart)
}

// TestTS39_RetireDoneMoveSync checks the sync of a done move. A source that is
// absent with a target in retired/pending syncs the target parent and the
// source parent before "moved". A failure of either sync gives the fixed line.
func TestTS39_RetireDoneMoveSync(t *testing.T) {
	build := func(t *testing.T) *retireFx {
		f := newRetireFx(t)
		db, _ := f.rels()
		f.pending("origin " + retireOrigin + "\n")
		f.put("retired/origins", []byte(retireOrigin+"\n"), 0o600)
		f.put("retired/pending/store/"+filepath.Base(db), []byte("db"), 0o600)
		f.put("retired/pending/checkpoint.state", []byte(retireOrigin+"\n0\nold\n"), 0o600)
		return f
	}
	// The parents in the order of the entries: the database, then the state.
	want := []string{"retired/pending/store", ".", "retired/pending", "."}
	t.Run("the syncs", func(t *testing.T) {
		var seen []string
		f := build(t)
		safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
			if step == "dirsync" {
				seen = append(seen, name)
			}
			return nil
		}})
		f.run()
		if f.code != 0 || !strings.Contains(f.out.String(), "moved: checkpoint.state\n") || !slices.Equal(seen, want) {
			t.Fatalf("exit %d, stderr %q, syncs %q; want exit 0 and %q", f.code, f.err.String(), seen, want)
		}
	})
	for _, fail := range []string{"retired/pending/store", "retired/pending", "."} {
		t.Run(fail, func(t *testing.T) {
			f := build(t)
			safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
				if step == "dirsync" && name == fail {
					return fmt.Errorf("sync fails")
				}
				return nil
			}})
			f.run().exit1(wantDoneSync)
		})
	}
}

// TestTS39_RetireKeyOnly checks a state with the key only. The first run writes
// the public key file to retired/pending, removes the key and then refuses. A
// run with another origin refuses and changes nothing. A run with the old
// origin prints the key lines and completes.
func TestTS39_RetireKeyOnly(t *testing.T) {
	skey, vkey, err := note.GenerateKey(rand.Reader, retireOrigin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	f := newRetireFx(t)
	f.put("keys/checkpoint.key", []byte(skey), 0o600)
	// The last entry has a source and a target. So the run refuses after the
	// key removal.
	f.put("writer.stop", []byte("a"), 0o600)
	f.put("retired/pending/writer.stop", []byte("b"), 0o600)
	f.run().exit1(retireBothLine)
	vk := "retired/pending/keys/checkpoint.vkey"
	if f.exists("keys/checkpoint.key") || f.read(vk) != vkey+"\n" {
		t.Fatalf("the key stays, or the public key file is %q", f.read(vk))
	}
	f.mode(vk, 0o600)
	v, err := note.NewVerifier(strings.TrimSpace(f.read(vk)))
	if err != nil || v.Name() != retireOrigin {
		t.Errorf("the public key file does not name the origin: %v", err)
	}
	cfg := f.cfg
	f.cfg = writeFile(t, strings.Replace(validBody(t), "origin: test/origin", "origin: second/origin", 1))
	before := snapshot(t, f.dir, true)
	f.run().refused(before, wantOrigin)
	if got := f.read("retired/origins"); got != retireOrigin+"\n" {
		t.Errorf("retired/origins: %q", got)
	}
	f.cfg = cfg
	f.remove("retired/pending/writer.stop")
	want := fmt.Sprintf("retired public key: %s\nretired key hash: %08x\n", vkey, signer.KeyHash())
	if f.run(); f.code != 0 || !strings.Contains(f.out.String(), want) {
		t.Errorf("exit %d, stdout %q, stderr %q; want %q", f.code, f.out.String(), f.err.String(), want)
	}
}

// TestTS39_RetireKeyOnlyWriteFails checks a failed write of the public key
// file. It gives the fixed line, and the key stays in place.
func TestTS39_RetireKeyOnlyWriteFails(t *testing.T) {
	f := crashStates(t)["key only"](t)
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if step == "sync" && strings.Contains(name, "checkpoint.vkey") {
			return fmt.Errorf("sync fails")
		}
		return nil
	}})
	f.run().exit1(wantPubLine)
	if !f.exists("keys/checkpoint.key") || f.exists("retired/pending/keys/checkpoint.vkey") {
		t.Error("the key is gone, or the public key file is in retired/pending")
	}
}

// TestTS39_RetireNextStart checks the starts after a complete retire. The
// state is the one that a real start made. A start with the old origin refuses.
// It opens no log, no store and no key. A start with a new origin makes a new
// key with the new name. It signs the checkpoint of size 0.
func TestTS39_RetireNextStart(t *testing.T) {
	f := newRetireFx(t)
	var first opens
	s, _ := launch(t, f.startOf(retireOrigin), first.deps())
	if s.refusal() != "" || first.log != 1 || first.store != 1 || !f.exists("keys/checkpoint.key") || !f.exists("checkpoint.state") {
		t.Fatalf("the first start: refusal %q, opens %+v", s.refusal(), first)
	}
	s.Stop()
	f.run()
	if f.code != 0 || f.exists("keys/checkpoint.key") || f.exists("checkpoint.state") {
		t.Fatalf("retire: exit %d, stderr %q", f.code, f.err.String())
	}
	f.refusesStart(retireOrigin, wantRetiredStart)
	if f.exists("keys/checkpoint.key") {
		t.Error("a refused start made a key")
	}

	const next = "new/origin"
	var o opens
	s, _ = launch(t, f.startOf(next), o.deps())
	if got := s.refusal(); got != "" || o.log != 1 || o.store != 1 {
		t.Fatalf("start with a new origin: refusal %q, opens %+v", got, o)
	}
	s.Stop()
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	key, vkey, err := tlog.ReadKeyParts(root)
	if err != nil || !key.Present || key.Name != next || !vkey.Present || vkey.Name != next {
		t.Errorf("key %+v, public key %+v, error %v; want both with the name %q", key, vkey, err, next)
	}
	if st := strings.Split(f.read("checkpoint.state"), "\n"); st[0] != next || st[1] != "0" {
		t.Errorf("checkpoint.state starts with %q; want the new origin and tree size 0", st[:2])
	}
	// The note must verify with the new public key.
	v, err := note.NewVerifier(vkey.VKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open([]byte(f.read("checkpoint.state")), note.VerifierList(v)); err != nil {
		t.Errorf("checkpoint.state does not verify with the new public key: %v", err)
	}
}
