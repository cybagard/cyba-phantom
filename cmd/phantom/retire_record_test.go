package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

// The fixed stderr lines of the record, as full text.
const (
	wantRecDir = "phantom: key retire: the directory retired/ cannot be" +
		" used safely or written"
	wantRecOrigins = "phantom: key retire: the record retired/origins" +
		" cannot be read, or it cannot take another origin"
	wantRecDone = "phantom: key retire: this origin is already in the" +
		" record retired/origins"
	wantRecName = "phantom: key retire: retired/ has no free name for" +
		" today; retired/pending stays"
)

const retireDay = "2026-12-28" // the date of the fixed clock

// read returns the content of a file below the state directory as a string.
func (f *retireFx) read(name string) string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

// mode checks the type and permission bits of an entry of the state directory.
func (f *retireFx) mode(name string, want os.FileMode) {
	f.t.Helper()
	fi, err := os.Lstat(filepath.Join(f.dir, name))
	if err != nil || fi.Mode() != want {
		f.t.Errorf("%s: %v, %v; want mode %v", name, fi, err, want)
	}
}

// pending makes retired/pending. When retireTxt is not empty, it also writes
// retire.txt with that content.
func (f *retireFx) pending(retireTxt string) {
	f.t.Helper()
	for _, d := range []string{"retired", "retired/pending"} {
		if err := os.MkdirAll(filepath.Join(f.dir, d), 0o700); err != nil {
			f.t.Fatal(err)
		}
	}
	if retireTxt != "" {
		f.put("retired/pending/retire.txt", []byte(retireTxt), 0o600)
	}
}

// TestTS39_RetireRecord checks the record of a good run. It checks the
// directories, the modes, retire.txt, origins and the printed name.
func TestTS39_RetireRecord(t *testing.T) {
	rows := []struct {
		name string
		key  bool
		keys func(vkey string, hash uint32) string
	}{
		{"key present", true, func(v string, h uint32) string {
			return "public key " + v + "\n" + fmt.Sprintf("key hash %08x\n", h)
		}},
		{"key absent", false, func(string, uint32) string { return "public key absent\n" }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newRetireFx(t)
			var vkey string
			var hash uint32
			if r.key {
				skey, v := f.key(retireOrigin)
				s, err := note.NewSigner(skey)
				if err != nil {
					t.Fatal(err)
				}
				vkey, hash = v, s.KeyHash()
			}
			if f.run(); f.code != 0 || !strings.HasSuffix(f.out.String(), "retired directory: retired/"+retireDay+"\n") {
				t.Fatalf("exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
			}
			f.mode("retired", os.ModeDir|0o700)
			f.mode("retired/"+retireDay, os.ModeDir|0o700)
			f.mode("retired/"+retireDay+"/retire.txt", 0o600)
			f.mode("retired/origins", 0o600)
			want := "origin test/origin\ntime 2026-12-28T10:00:00Z\n" + r.keys(vkey, hash)
			if got := f.read("retired/" + retireDay + "/retire.txt"); got != want {
				t.Errorf("retire.txt %q; want %q", got, want)
			}
			if got := f.read("retired/origins"); got != "test/origin\n" {
				t.Errorf("origins %q", got)
			}
			if _, err := os.Lstat(filepath.Join(f.dir, "retired/pending")); err == nil {
				t.Error("retired/pending stays")
			}
		})
	}
}

// TestTS39_RetireResume checks that a run with a retired/pending resumes into
// it and never reads retire.txt. Planted bytes stay. The output is the same
// as the output of a first run. Each row checks retire.txt in the final
// directory and the origins file. A resume with the origin already recorded
// does not write origins.
func TestTS39_RetireResume(t *testing.T) {
	const planted = "origin /etc/passwd\ntime never\nmove /a /b\n"
	base := newRetireFx(t).run()
	if base.code != 0 {
		t.Fatalf("exit %d, stderr %q", base.code, base.err.String())
	}
	rows := []struct {
		name, retireTxt, origins, wantTxt string
	}{
		{"retire.txt unchanged", "origin test/origin\n", "", "origin test/origin\n"},
		{"retire.txt changed", planted, "", planted},
		{"retire.txt absent", "", "", "origin test/origin\ntime 2026-12-28T10:00:00Z\npublic key absent\n"},
		{"origin already recorded", planted, "a/b\ntest/origin\n", planted},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newRetireFx(t)
			f.pending(r.retireTxt)
			wantOrigins := "test/origin\n"
			if r.origins != "" {
				f.put("retired/origins", []byte(r.origins), 0o600)
				wantOrigins = r.origins
			}
			var before []string
			if r.origins != "" {
				before = snapshot(t, filepath.Join(f.dir, "retired/origins"), true)
			}
			f.run()
			if f.code != 0 || f.out.String() != base.out.String() || f.err.Len() != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %q", f.code, f.out.String(), f.err.String(), base.out.String())
			}
			if got := f.read("retired/" + retireDay + "/retire.txt"); got != r.wantTxt {
				t.Errorf("retire.txt %q; want %q", got, r.wantTxt)
			}
			if got := f.read("retired/origins"); got != wantOrigins {
				t.Errorf("origins %q; want %q", got, wantOrigins)
			}
			if r.origins != "" && !slices.Equal(before, snapshot(t, filepath.Join(f.dir, "retired/origins"), true)) {
				t.Error("origins was written with the origin already in it")
			}
		})
	}
}

// lines makes n bytes of origin lines of at most 101 bytes each.
func lines(n int) []byte {
	var b []byte
	for n > 0 {
		l := min(n, 101)
		b = append(b, strings.Repeat("a", l-1)...)
		b = append(b, '\n')
		n -= l
	}
	return b
}

// TestTS39_RetireOrigins checks the refusals about retired/origins. Each one
// changes nothing. The new line "test/origin\n" has 12 bytes.
// The limit is 64 KiB.
func TestTS39_RetireOrigins(t *testing.T) {
	rows := []struct {
		name    string
		origins []byte
		mode    os.FileMode
		want    string
	}{
		{"origin recorded", []byte("a\ntest/origin\n"), 0o600, wantRecDone},
		{"bad line", []byte("a b\n"), 0o600, wantRecOrigins},
		{"no final LF", []byte("a\nb"), 0o600, wantRecOrigins},
		{"empty file", []byte{}, 0o600, wantRecOrigins},
		{"empty line", []byte("a\n\nb\n"), 0o600, wantRecOrigins},
		{"line over 128 bytes", append([]byte(strings.Repeat("a", 129)), '\n'), 0o600, wantRecOrigins},
		{"one byte over the limit", lines(64<<10 - 11), 0o600, wantRecOrigins},
		{"mode 0644", []byte("a\n"), 0o644, wantRecOrigins},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newRetireFx(t)
			f.put("retired/origins", r.origins, r.mode)
			before := snapshot(t, f.dir, true)
			f.run().refused(before, r.want)
		})
	}
	t.Run("the limit size fits", func(t *testing.T) {
		f := newRetireFx(t)
		f.put("retired/origins", lines(64<<10-12), 0o600)
		if f.run(); f.code != 0 || len(f.read("retired/origins")) != 64<<10 {
			t.Errorf("exit %d, stderr %q", f.code, f.err.String())
		}
	})
}

// TestTS39_RetireName checks the name of the final directory: one day, many
// retires.
func TestTS39_RetireName(t *testing.T) {
	t.Run("two origins on one day", func(t *testing.T) {
		f := newRetireFx(t)
		f.run()
		f.cfg = writeFile(t, strings.Replace(validBody(t), "origin: test/origin", "origin: second/origin", 1))
		f.run()
		if f.code != 0 || !strings.HasSuffix(f.out.String(), "retired directory: retired/"+retireDay+".2\n") {
			t.Fatalf("exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
		}
		if f.read("retired/"+retireDay+"/retire.txt") == f.read("retired/"+retireDay+".2/retire.txt") {
			t.Error("the two directories have the same retire.txt")
		}
		if got := f.read("retired/origins"); got != "test/origin\nsecond/origin\n" {
			t.Errorf("origins %q", got)
		}
	})
	taken := func(f *retireFx, upTo int) {
		f.pending("")
		f.put("retired/"+retireDay+"/x", nil, 0o600)
		for n := 2; n <= upTo; n++ {
			f.put("retired/"+retireDay+"."+strconv.Itoa(n)+"/x", nil, 0o600)
		}
	}
	t.Run("the name .99 is the last", func(t *testing.T) {
		f := newRetireFx(t)
		taken(f, 98)
		if f.run(); f.code != 0 || !strings.HasSuffix(f.out.String(), "retired/"+retireDay+".99\n") {
			t.Errorf("exit %d, stdout %q, stderr %q", f.code, f.out.String(), f.err.String())
		}
	})
	t.Run("no name after .99", func(t *testing.T) {
		f := newRetireFx(t)
		taken(f, 99)
		f.run().exit1(wantRecName)
		f.mode("retired/pending", os.ModeDir|0o700)
	})
}

// TestTS39_RetireLink checks that a link at retired/ or at retired/pending is
// refused and not followed. The target is inside the state directory.
func TestTS39_RetireLink(t *testing.T) {
	// The pending target is inside retired/, so only the link check refuses it.
	rows := []struct{ name, link, to, dir string }{
		{"retired", "retired", "target", "target"},
		{"pending", "retired/pending", "target", "retired/target"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newRetireFx(t)
			if r.link != "retired" {
				f.pending("")
				if err := os.Remove(filepath.Join(f.dir, r.link)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(f.dir, r.dir), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(r.to, filepath.Join(f.dir, r.link)); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, f.dir, true)
			f.run().refused(before, wantRecDir)
			if es, err := os.ReadDir(filepath.Join(f.dir, r.dir)); err != nil || len(es) != 0 {
				t.Errorf("the link target has %v, %v", es, err)
			}
		})
	}
}
