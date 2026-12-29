package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

// rels gives the store.path and the tlog.dir of the fixture config, relative
// to the state directory.
func (f *retireFx) rels() (db, tlogDir string) {
	f.t.Helper()
	p, err := config.LoadPaths(f.cfg, f.env, netFor(true))
	if err != nil {
		f.t.Fatal(err)
	}
	r := func(abs string) string {
		s, err := filepath.Rel(config.DefaultStateRoot, abs)
		if err != nil {
			f.t.Fatal(err)
		}
		return filepath.ToSlash(s)
	}
	return r(p.StorePath), r(p.TLogDir)
}

// fill writes each entry of the move list and the files that stay. It returns
// the sources and the targets of the moved entries in the order of the list.
// The key is not in them: it is removed, and it stays in the state directory.
func (f *retireFx) fill() (src, dst []string) {
	f.t.Helper()
	db, tl := f.rels()
	b := "store/" + path.Base(db)
	src = []string{db, db + "-wal", db + "-shm", db + "-journal", tl, "checkpoints",
		"checkpoint.state", "checkpoint.state.tmp", "keys/checkpoint.vkey", "writer.stop"}
	dst = append([]string{b, b + "-wal", b + "-shm", b + "-journal", "tlog"}, src[5:]...)
	for i, s := range src {
		if i == 4 || i == 5 {
			s += "/c" // a directory has a file
		}
		f.put(s, []byte("data "+s), 0o600)
	}
	_, v := f.key(retireOrigin)
	f.put("keys/checkpoint.vkey", []byte(v+"\n"), 0o644)
	f.put("keys/install.key", []byte("ik"), 0o600)
	f.put("keys/install.pub", []byte("ip"), 0o644)
	f.put("checkpoint.state", []byte(retireOrigin+"\n0\nAAAA\n"), 0o600)
	return src, dst
}

// remove deletes the files below the state directory.
func (f *retireFx) remove(names ...string) {
	f.t.Helper()
	for _, n := range names {
		if err := os.Remove(filepath.Join(f.dir, n)); err != nil {
			f.t.Fatal(err)
		}
	}
}

// exists reports whether an entry is at the name below the state directory. A
// link counts as an entry and is not followed.
func (f *retireFx) exists(name string) bool {
	_, err := os.Lstat(filepath.Join(f.dir, name))
	return err == nil
}

// TestTS39_RetireMoves checks each move, the key removal and the modes of the
// made directories. It checks what stays. No private key text is left.
func TestTS39_RetireMoves(t *testing.T) {
	f := newRetireFx(t)
	src, dst := f.fill()
	skey := f.read("keys/checkpoint.key")
	if f.run(); f.code != 0 || f.err.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", f.code, f.err.String())
	}
	rd := "retired/" + retireDay + "/"
	for i, s := range src {
		if f.exists(s) {
			t.Errorf("%s stays in the state directory", s)
		}
		if !f.exists(rd + dst[i]) {
			t.Errorf("%s is not in the retired directory", dst[i])
		}
	}
	for i := range 4 {
		if got := f.read(rd + dst[i]); got != "data "+src[i] {
			t.Errorf("%s: %q", dst[i], got)
		}
	}
	for _, d := range []string{"store", "keys", "tlog", "checkpoints"} {
		f.mode(rd+d, os.ModeDir|0o700)
	}
	if f.exists("keys/checkpoint.key") || f.exists(rd+"keys/checkpoint.key") {
		t.Error("keys/checkpoint.key stays")
	}
	for _, name := range []string{"keys/install.key", "keys/install.pub", lockName} {
		if !f.exists(name) {
			t.Errorf("%s is gone", name)
		}
	}
	txt := f.read(rd + "retire.txt")
	for _, sec := range secretsIn(skey) {
		if strings.Contains(f.out.String()+f.err.String()+txt, sec) {
			t.Errorf("the output or the record holds %q", sec)
		}
	}
}

// TestTS39_RetireKeySync checks that keys/ is synced after the key is removed.
// A failed sync refuses the run. The run that resumes with the key absent
// syncs keys/ again before it prints "absent". That run syncs keys/ two times.
// One sync is for the done move of the public key file. One is for the key.
func TestTS39_RetireKeySync(t *testing.T) {
	f := newRetireFx(t)
	f.fill()
	var syncs int
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if step == "dirsync" && name == "keys" && !f.exists("keys/checkpoint.key") {
			syncs++
			if syncs == 1 {
				return errors.New("sync fails")
			}
		}
		return nil
	}})
	f.run().exit1(wantKeysSync)
	if syncs != 1 || f.exists("keys/checkpoint.key") {
		t.Errorf("%d syncs after the removal, or the key stays", syncs)
	}
	if f.run(); f.code != 0 || syncs != 3 || !strings.Contains(f.out.String(), "absent: keys/checkpoint.key\n") {
		t.Errorf("exit %d, %d syncs, stdout %q, stderr %q", f.code, syncs, f.out.String(), f.err.String())
	}
}

// TestTS39_RetireKeyType checks the type rule of the key removal itself, past
// the origin check. A link or a directory at keys/checkpoint.key gives the type
// line, and the entry stays.
func TestTS39_RetireKeyType(t *testing.T) {
	for _, kind := range []string{"link", "dir"} {
		t.Run(kind, func(t *testing.T) {
			f := newRetireFx(t)
			f.fill()
			f.swap("keys/checkpoint.key", kind)
			root, err := os.OpenRoot(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			e := retireEntry{"keys/checkpoint.key", "keys/checkpoint.key", entryKey}
			verb, line := moveEntry(root, root, e)
			if verb != "" || line != retireTypeLine || !f.exists(e.src) {
				t.Errorf("verb %q, line %q, entry present %v", verb, line, f.exists(e.src))
			}
		})
	}
}

// swap replaces the entry with a link, a directory or a file.
func (f *retireFx) swap(name, kind string) {
	f.t.Helper()
	p := filepath.Join(f.dir, name)
	f.put("real", []byte("x"), 0o600)
	err := os.RemoveAll(p)
	switch {
	case err != nil:
	case kind == "link":
		err = os.MkdirAll(filepath.Dir(p), 0o700)
		if err == nil {
			err = os.Symlink("real", p)
		}
	case kind == "dir":
		err = os.MkdirAll(p, 0o700)
	default:
		f.put(name, []byte("x"), 0o600)
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

// TestTS39_RetireMoveFaults checks the refusals of the moves. Each gives exit
// 1 and one fixed line. retired/pending and the earlier moves stay.
func TestTS39_RetireMoveFaults(t *testing.T) {
	rows := []struct {
		name string
		src  int // index of the entry in fill
		kind string
	}{
		{"database is a directory", 0, "dir"}, {"wal is a link", 1, "link"},
		{"shm is a directory", 2, "dir"}, {"journal is a link", 3, "link"},
		{"tlog.dir is a file", 4, "file"}, {"checkpoints is a link", 5, "link"},
		{"state.tmp is a directory", 7, "dir"}, {"writer.stop is a link", 9, "link"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newRetireFx(t)
			src, _ := f.fill()
			f.swap(src[r.src], r.kind)
			f.run().exit1(retireTypeLine)
			if !f.exists("retired/pending/retire.txt") || !f.exists(src[r.src]) {
				t.Error("retired/pending or the source is gone")
			}
		})
	}
	t.Run("the key is a link or a directory", func(t *testing.T) {
		for _, kind := range []string{"link", "dir"} {
			f := newRetireFx(t)
			f.fill()
			f.swap("keys/checkpoint.key", kind)
			f.run().exit1(wantPart) // the origin check refuses it
			if !f.exists("keys/checkpoint.key") {
				t.Errorf("%s: the entry is gone", kind)
			}
		}
	})
	t.Run("source and target both exist", func(t *testing.T) {
		f := newRetireFx(t)
		src, dst := f.fill()
		// The moved state is read by the origin check, so it has a first line.
		f.put("retired/pending/"+dst[6], []byte(retireOrigin+"\n0\nold\n"), 0o600)
		f.run().exit1(retireBothLine)
		if f.read("retired/pending/"+dst[6]) != retireOrigin+"\n0\nold\n" || !f.exists(src[6]) {
			t.Error("a file changed")
		}
		for i := range 6 {
			if f.exists(src[i]) || !f.exists("retired/pending/"+dst[i]) {
				t.Errorf("entry %d is not done", i)
			}
		}
		if !f.exists("retired/pending/retire.txt") {
			t.Error("retired/pending is gone")
		}
	})
}

// TestTS39_RetireNested checks a store.path and a tlog.dir below a directory.
// The target names stay. A parent open to the group refuses the move.
func TestTS39_RetireNested(t *testing.T) {
	nest := func(t *testing.T) *retireFx {
		f := newRetireFx(t)
		f.env = []string{"PHANTOM_STORE_PATH=" + config.DefaultStateRoot + "/data/phantom.db",
			"PHANTOM_TLOG_DIR=" + config.DefaultStateRoot + "/data/log"}
		return f
	}
	t.Run("good run", func(t *testing.T) {
		f := nest(t)
		f.fill()
		if f.run(); f.code != 0 {
			t.Fatalf("exit %d, stderr %q", f.code, f.err.String())
		}
		for _, name := range []string{"store/phantom.db", "store/phantom.db-wal", "tlog/c"} {
			if !f.exists("retired/" + retireDay + "/" + name) {
				t.Errorf("%s is not in the retired directory", name)
			}
		}
	})
	t.Run("a parent open to the group", func(t *testing.T) {
		f := nest(t)
		f.fill()
		if err := os.Chmod(filepath.Join(f.dir, "data"), 0o755); err != nil {
			t.Fatal(err)
		}
		f.run().exit1(retireMoveLine)
		if !f.exists("retired/pending") {
			t.Error("retired/pending is gone")
		}
	})
}

// TestTS39_RetireResumeMoves checks the resume into retired/pending. An absent
// source with a target is a done move. A changed retire.txt changes no move.
func TestTS39_RetireResumeMoves(t *testing.T) {
	t.Run("done moves", func(t *testing.T) {
		f := newRetireFx(t)
		src, dst := f.fill()
		f.pending("")
		for _, i := range []int{0, 6} {
			f.put("retired/pending/"+dst[i], []byte(retireOrigin+"\n0\ndone\n"), 0o600)
		}
		f.remove(src[0], src[6], "writer.stop")
		f.run()
		if f.code != 0 || !strings.Contains(f.out.String(), "moved: "+dst[0]+"\n") ||
			!strings.Contains(f.out.String(), "moved: checkpoint.state\n") ||
			!strings.Contains(f.out.String(), "absent: writer.stop\n") {
			t.Errorf("exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
		}
	})
	t.Run("a target directory that is a file", func(t *testing.T) {
		f := newRetireFx(t)
		src, _ := f.fill()
		f.pending("")
		f.put("retired/pending/store", []byte("x"), 0o600)
		f.run().exit1(retireDirLine)
		f.remove(src[0])
		f.run().exit1(retireMoveLine)
	})
	t.Run("a done move with the wrong type", func(t *testing.T) {
		rows := []struct {
			name, kind string
			i          int // the entry in fill
		}{
			{"link at a file target", "link", 0}, {"directory at a file target", "dir", 7},
			{"file at a directory target", "file", 5}, {"link at a directory target", "link", 4},
		}
		for _, r := range rows {
			t.Run(r.name, func(t *testing.T) {
				f := newRetireFx(t)
				src, dst := f.fill()
				f.pending("")
				if err := os.RemoveAll(filepath.Join(f.dir, src[r.i])); err != nil {
					t.Fatal(err)
				}
				f.swap("retired/pending/"+dst[r.i], r.kind)
				f.run().exit1(retireTypeLine)
				if !f.exists("retired/pending/retire.txt") {
					t.Error("retired/pending is gone")
				}
			})
		}
	})
	t.Run("a changed record", func(t *testing.T) {
		skey, vkey, err := note.GenerateKey(rand.Reader, retireOrigin)
		if err != nil {
			t.Fatal(err)
		}
		var outs, trees []string
		// The control keeps the record that the first run wrote.
		for _, txt := range []string{"", "origin /etc/passwd\nmove /a /b\n"} {
			f := newRetireFx(t)
			f.fill()
			f.put("keys/checkpoint.key", []byte(skey), 0o600)
			f.put("keys/checkpoint.vkey", []byte(vkey+"\n"), 0o644)
			// The first run stops at this target, before the key removal.
			f.put("retired/pending/checkpoint.state.tmp", []byte("old"), 0o600)
			f.run().exit1(retireBothLine)
			if !f.exists("keys/checkpoint.key") {
				t.Fatal("the first run removed the key")
			}
			f.remove("retired/pending/checkpoint.state.tmp")
			if txt != "" {
				f.put("retired/pending/retire.txt", []byte(txt), 0o600)
			}
			f.run()
			if f.code != 0 || f.exists("keys/checkpoint.key") ||
				!strings.Contains(f.out.String(), "removed: keys/checkpoint.key\n") {
				t.Fatalf("exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
			}
			var tree []string
			for _, l := range snapshot(t, filepath.Join(f.dir, "retired", retireDay), false) {
				l = strings.TrimPrefix(l, filepath.Join(f.dir, "retired", retireDay))
				if !strings.HasPrefix(l, "/retire.txt") && !strings.HasPrefix(l, "|") {
					tree = append(tree, l)
				}
			}
			outs, trees = append(outs, f.out.String()), append(trees, strings.Join(tree, "\n"))
		}
		if outs[0] != outs[1] || trees[0] != trees[1] {
			t.Errorf("the two runs differ:\n%q\n%q\n%q\n%q", outs[0], outs[1], trees[0], trees[1])
		}
	})
}

// TestTS39_RetireResumeOrigin checks the origin check of a resume. An earlier
// run moved the parts and removed the key. The parts in retired/pending
// count, and the printout keeps the removed key.
func TestTS39_RetireResumeOrigin(t *testing.T) {
	// first makes a run that moves the parts, removes the key and then
	// refuses at a planted target. It gives the lines of the key printout.
	first := func(t *testing.T) (*retireFx, string) {
		f := newRetireFx(t)
		f.fill()
		s, err := note.NewSigner(f.read("keys/checkpoint.key"))
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("retired public key: %s\nretired key hash: %08x\n",
			strings.TrimSpace(f.read("keys/checkpoint.vkey")), s.KeyHash())
		f.put("retired/pending/writer.stop", []byte("old"), 0o600)
		f.run().exit1(retireBothLine)
		if f.exists("keys/checkpoint.key") || f.exists("keys/checkpoint.vkey") || f.exists("checkpoint.state") {
			t.Fatal("the first run left a part or the key")
		}
		f.remove("retired/pending/writer.stop")
		return f, want
	}
	t.Run("the same origin", func(t *testing.T) {
		f, want := first(t)
		if f.run(); f.code != 0 || !strings.Contains(f.out.String(), want) {
			t.Errorf("exit %d, stdout %q, stderr %q; want %q", f.code, f.out.String(), f.err.String(), want)
		}
	})
	t.Run("another origin", func(t *testing.T) {
		f, _ := first(t)
		f.cfg = writeFile(t, strings.Replace(validBody(t), "origin: test/origin", "origin: second/origin", 1))
		before := snapshot(t, f.dir, true)
		f.run().refused(before, wantOrigin)
		if got := f.read("retired/origins"); got != retireOrigin+"\n" {
			t.Errorf("retired/origins: %q", got)
		}
	})
	t.Run("a public key of another origin in pending", func(t *testing.T) {
		f, _ := first(t)
		_, v, err := note.GenerateKey(rand.Reader, "other/origin")
		if err != nil {
			t.Fatal(err)
		}
		f.put("retired/pending/keys/checkpoint.vkey", []byte(v+"\n"), 0o644)
		before := snapshot(t, f.dir, true)
		f.run().refused(before, wantOrigin)
	})
	t.Run("the state in pending names another origin", func(t *testing.T) {
		f, _ := first(t)
		f.put("retired/pending/checkpoint.state", []byte("other/origin\n0\nAAAA\n"), 0o600)
		before := snapshot(t, f.dir, true)
		f.run().refused(before, wantOrigin)
	})
	t.Run("a part in pending that cannot be read", func(t *testing.T) {
		f, _ := first(t)
		f.put("retired/pending/keys/checkpoint.vkey", []byte("bad\n"), 0o644)
		before := snapshot(t, f.dir, true)
		f.run().refused(before, wantPart)
	})
	t.Run("a pending that breaks the rule", func(t *testing.T) {
		f, _ := first(t)
		if err := os.Chmod(filepath.Join(f.dir, "retired/pending"), 0o755); err != nil {
			t.Fatal(err)
		}
		f.run().exit1(wantRecDir)
	})
}
