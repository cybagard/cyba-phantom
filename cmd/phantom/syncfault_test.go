package main

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
	"github.com/cybagard/cyba-phantom/internal/tlog"
)

const (
	bootNow   = "11111111-2222-3333-4444-555555555555"
	bootEarly = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

// faultRig is a start with a runtime directory and a boot id.
type faultRig struct {
	runtime string
	o       opens
	log     *syncBuf
}

func newFaultRig(t *testing.T) *faultRig {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &faultRig{runtime: dir, log: &syncBuf{}}
}

func (r *faultRig) file() string { return filepath.Join(r.runtime, faultName) }

// start runs start with the state directory of p and the boot id boot. It
// returns the refusal line of the store part.
func (r *faultRig) start(t *testing.T, p startParams, boot string, d startDeps) (line string) {
	t.Helper()
	p.BootCheck, p.RuntimeDir = true, r.runtime
	d.bootID = func() (string, error) { return boot, nil }
	s, _ := launchLog(t, p, d, slog.New(slog.NewTextHandler(r.log, nil)))
	return s.refusal()
}

// text returns the fault file, or "" if there is none.
func (r *faultRig) text() string {
	b, _ := os.ReadFile(r.file())
	return string(b)
}

// failSteps fails each safefile step that fail selects. The test sets fail
// after the setup.
type failSteps struct {
	mu   sync.Mutex
	fail func(step, name string) bool
}

func hookSteps(t *testing.T) *failSteps {
	t.Helper()
	f := &failSteps{}
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail != nil && f.fail(step, name) {
			return syscall.EIO
		}
		return nil
	}})
	return f
}

func (f *failSteps) set(fail func(step, name string) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fail
}

// T-S-38: a failed fsync of the log writes the fault file with the boot id.
// A start in the same boot refuses with the fixed line and opens no log. A
// start after a reboot works and removes the file.
func TestTS38_FailedSyncRefusesTheNextStartOfTheSameBoot(t *testing.T) {
	for _, c := range []struct {
		name string
		fail func(step, name string) bool
	}{
		{"log directory", func(step, name string) bool { return step == "dirsync" && name == "tlog" }},
		{"tree head", func(step, name string) bool { return step == "sync" && name == "head.tmp" }},
		{"key file", func(step, name string) bool { return step == "sync" && name == "checkpoint.key.tmp" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newFaultRig(t)
			p := testParams(t, "events.db")
			h := hookSteps(t)
			h.set(c.fail)
			if line := r.start(t, p, bootNow, r.o.deps()); line != "" {
				t.Fatalf("the first start refused with %q", line)
			}
			if got := r.text(); got != bootNow+"\n" {
				t.Fatalf("fault file %q, want the boot id", got)
			}
			h.set(nil)
			var second opens
			line := r.start(t, p, bootNow, second.deps())
			if line != lineRestart || second.log != 0 || second.store != 0 {
				t.Errorf("second start: line %q, log opens %d, store opens %d; want %q, 0, 0", line, second.log, second.store, lineRestart)
			}
			if strings.Contains(line, r.runtime) {
				t.Errorf("the line %q has the path", line)
			}
			var third opens
			if line := r.start(t, testParams(t, "events.db"), bootEarly, third.deps()); line != "" || third.log != 1 {
				t.Errorf("start after a reboot: line %q, log opens %d; want none, 1", line, third.log)
			}
			if _, err := os.Lstat(r.file()); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the fault file stays after a reboot: %v", err)
			}
		})
	}
}

// T-S-38: a failed write or rename of the log writes no fault file.
func TestTS38_OtherFailedStepWritesNoFaultFile(t *testing.T) {
	for _, st := range []string{"write", "rename"} {
		t.Run(st, func(t *testing.T) {
			r := newFaultRig(t)
			hookSteps(t).set(func(step, name string) bool { return step == st && name == "head.tmp" })
			r.start(t, testParams(t, "events.db"), bootNow, r.o.deps())
			if got := r.text(); got != "" {
				t.Errorf("fault file %q, want none", got)
			}
		})
	}
}

// T-S-38: a fault file of an earlier boot is removed and the start works.
func TestTS38_FileOfAnEarlierBootIsRemoved(t *testing.T) {
	r := newFaultRig(t)
	if err := os.WriteFile(r.file(), []byte(bootEarly+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps()); line != "" || r.o.log != 1 {
		t.Fatalf("line %q, log opens %d; want none, 1", line, r.o.log)
	}
	if got := r.text(); got != "" {
		t.Errorf("fault file %q, want none", got)
	}
	if !strings.Contains(r.log.String(), "sync fault file of an earlier boot removed") {
		t.Errorf("no info line in %q", r.log.String())
	}
}

// T-S-38: a start with no fault file works.
func TestTS38_NoFileStarts(t *testing.T) {
	r := newFaultRig(t)
	if line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps()); line != "" || r.o.log != 1 {
		t.Fatalf("line %q, log opens %d; want none, 1", line, r.o.log)
	}
}

// T-S-38: a fault file that is not one boot id, that has the wrong mode, owner
// or link count, or that is not a regular file refuses the start with
// lineFault. The start opens no log.
func TestTS38_BadFaultFileRefuses(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(t *testing.T, r *faultRig)
	}{
		{"not an id", func(t *testing.T, r *faultRig) { writeFault(t, r, "not a boot id\n") }},
		{"no newline", func(t *testing.T, r *faultRig) { writeFault(t, r, bootEarly) }},
		{"two lines", func(t *testing.T, r *faultRig) { writeFault(t, r, bootEarly+"\n"+bootNow+"\n") }},
		{"empty", func(t *testing.T, r *faultRig) { writeFault(t, r, "") }},
		// Each text has 36 characters with the dashes in place.
		{"upper case", func(t *testing.T, r *faultRig) { writeFault(t, r, strings.ToUpper(bootEarly)+"\n") }},
		{"letter g", func(t *testing.T, r *faultRig) { writeFault(t, r, "gggggggg-bbbb-cccc-dddd-eeeeeeeeeeee\n") }},
		{"too long", func(t *testing.T, r *faultRig) { writeFault(t, r, strings.Repeat("a", 4096)) }},
		{"mode", func(t *testing.T, r *faultRig) {
			writeFault(t, r, bootEarly+"\n")
			if err := os.Chmod(r.file(), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"link", func(t *testing.T, r *faultRig) {
			target := filepath.Join(r.runtime, "target")
			if err := os.WriteFile(target, []byte(bootEarly+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, r.file()); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, r *faultRig) {
			if err := os.Mkdir(r.file(), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"second hard link", func(t *testing.T, r *faultRig) {
			writeFault(t, r, bootEarly+"\n")
			if err := os.Link(r.file(), filepath.Join(r.runtime, "other")); err != nil {
				t.Fatal(err)
			}
		}},
		{"another owner", func(t *testing.T, r *faultRig) {
			if os.Geteuid() != 0 {
				t.Skip("the test needs root to change the owner of a file")
			}
			writeFault(t, r, bootEarly+"\n")
			if err := os.Chown(r.file(), 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newFaultRig(t)
			c.make(t, r)
			line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps())
			if line != lineFault || r.o.log != 0 || r.o.store != 0 {
				t.Errorf("line %q, log opens %d, store opens %d; want %q, 0, 0", line, r.o.log, r.o.store, lineFault)
			}
		})
	}
}

func writeFault(t *testing.T, r *faultRig, text string) {
	t.Helper()
	if err := os.WriteFile(r.file(), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// T-S-38: a boot id that the host cannot give refuses the start.
func TestTS38_UnreadableBootIDRefuses(t *testing.T) {
	for name, boot := range map[string]func() (string, error){
		"error":     func() (string, error) { return "", errors.New("no boot id") },
		"empty":     func() (string, error) { return "", nil },
		"malformed": func() (string, error) { return "boot", nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := newFaultRig(t)
			p := testParams(t, "events.db")
			p.BootCheck, p.RuntimeDir = true, r.runtime
			d := r.o.deps()
			d.bootID = boot
			s, _ := launchLog(t, p, d, slog.New(slog.DiscardHandler))
			if line := s.refusal(); line != lineBootID || r.o.log != 0 {
				t.Errorf("line %q, log opens %d; want %q, 0", line, r.o.log, lineBootID)
			}
		})
	}
}

// T-S-38: a runtime directory that is not one absolute path, or that does not
// open, refuses the start.
func TestTS38_BadRuntimeDirectoryRefuses(t *testing.T) {
	r := newFaultRig(t)
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(r.runtime, link); err != nil {
		t.Fatal(err)
	}
	// The link is in a parent part. The last part has the right owner and mode.
	if err := os.Mkdir(filepath.Join(r.runtime, "leaf"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"link in a parent":    filepath.Join(link, "leaf"),
		"relative":            "run/phantom",
		"relative below root": strings.TrimPrefix(r.runtime, "/"),
		"two paths":           r.runtime + ":" + r.runtime,
		"not clean":           r.runtime + "/../" + filepath.Base(r.runtime),
		"not clean, dot":      r.runtime + "/.",
		"not clean, slashes":  r.runtime + "//x/..",
		"missing":             filepath.Join(r.runtime, "missing"),
		"link":                link,
		"root":                "/",
	} {
		t.Run(name, func(t *testing.T) {
			var o opens
			p := testParams(t, "events.db")
			p.BootCheck, p.RuntimeDir = true, dir
			d := o.deps()
			d.bootID = func() (string, error) { return bootNow, nil }
			s, _ := launchLog(t, p, d, slog.New(slog.DiscardHandler))
			if line := s.refusal(); line != lineRuntime || o.log != 0 {
				t.Errorf("line %q, log opens %d; want %q, 0", line, o.log, lineRuntime)
			}
		})
	}
}

// T-S-38: a runtime directory that another user owns refuses the start. The
// test needs root to change the owner.
func TestTS38_RuntimeDirectoryOfAnotherUserRefuses(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the test needs root to change the owner of a directory")
	}
	r := newFaultRig(t)
	if err := os.Chown(r.runtime, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps())
	if line != lineRuntime || r.o.log != 0 {
		t.Errorf("line %q, log opens %d; want %q, 0", line, r.o.log, lineRuntime)
	}
}

// T-S-38: with no runtime directory the start refuses with the fixed line that
// names RUNTIME_DIRECTORY. The start opens no log and no store.
func TestTS38_NoRuntimeDirectoryRefusesTheStart(t *testing.T) {
	r := newFaultRig(t)
	p := testParams(t, "events.db")
	p.BootCheck = true
	d := r.o.deps()
	d.bootID = func() (string, error) { return bootNow, nil }
	s, _ := launchLog(t, p, d, slog.New(slog.NewTextHandler(r.log, nil)))
	if line := s.refusal(); line != lineEnv || r.o.log != 0 || r.o.store != 0 {
		t.Fatalf("line %q, log opens %d, store opens %d; want %q, 0, 0", line, r.o.log, r.o.store, lineEnv)
	}
}

// T-S-38: a runtime directory that group or other can use refuses the start.
// A sticky directory with mode 1777 is one of them.
func TestTS38_RuntimeDirectoryModeRefuses(t *testing.T) {
	for name, mode := range map[string]os.FileMode{
		"0770": 0o770,
		"0777": 0o777,
		"1777": os.ModeSticky | 0o777,
		"0750": 0o750,
	} {
		t.Run(name, func(t *testing.T) {
			r := newFaultRig(t)
			if err := os.Chmod(r.runtime, mode); err != nil {
				t.Fatal(err)
			}
			line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps())
			if line != lineRuntime || r.o.log != 0 {
				t.Errorf("line %q, log opens %d; want %q, 0", line, r.o.log, lineRuntime)
			}
			if _, err := os.Lstat(r.file()); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the start made a fault file: %v", err)
			}
		})
	}
}

// T-S-38: a fault file that cannot be examined, and is not absent, refuses
// the start. The runtime directory loses its search bit after the open, so
// the examine of the name fails.
func TestTS38_FaultFileThatCannotBeExaminedRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can search a directory that has no search bit")
	}
	r := newFaultRig(t)
	t.Cleanup(func() { os.Chmod(r.runtime, 0o700) })
	safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(name string) {
		if name == faultName {
			if err := os.Chmod(r.runtime, 0o600); err != nil {
				t.Error(err)
			}
		}
	}})
	line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps())
	if line != lineFault || r.o.log != 0 {
		t.Errorf("line %q, log opens %d; want %q, 0", line, r.o.log, lineFault)
	}
}

// T-S-38: a fault file of an earlier boot that cannot be removed refuses the
// start with lineFault. The runtime directory has no write bit.
func TestTS38_FaultFileThatCannotBeRemovedRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove a file in a directory that has no write bit")
	}
	r := newFaultRig(t)
	writeFault(t, r, bootEarly+"\n")
	if err := os.Chmod(r.runtime, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.runtime, 0o700) })
	line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps())
	if line != lineFault || r.o.log != 0 {
		t.Errorf("line %q, log opens %d; want %q, 0", line, r.o.log, lineFault)
	}
}

// T-S-38: a fault file that does not open because the process has no free
// descriptor refuses the start with lineFault.
func TestTS38_FaultFileThatDoesNotOpenRefuses(t *testing.T) {
	r := newFaultRig(t)
	writeFault(t, r, bootEarly+"\n")
	safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(name string) {
		if name != faultName {
			return
		}
		var old syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
			t.Error(err)
			return
		}
		t.Cleanup(func() { syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old) })
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Error(err)
			return
		}
		low := old
		low.Cur = uint64(f.Fd()) // the lowest free descriptor
		f.Close()
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
			t.Error(err)
		}
	}})
	line := r.start(t, testParams(t, "events.db"), bootNow, r.o.deps())
	if line != lineFault || r.o.log != 0 {
		t.Errorf("line %q, log opens %d; want %q, 0", line, r.o.log, lineFault)
	}
}

// T-S-38: more than one report writes the fault file one time.
func TestTS38_ManyReportsWriteTheFileOnce(t *testing.T) {
	r := newFaultRig(t)
	renames := 0
	hookSteps(t).set(func(step, name string) bool {
		if step == "rename" && strings.HasPrefix(name, faultName) {
			renames++
		}
		return false
	})
	d := r.o.deps()
	d.openLog = func(_ *os.Root, _ string, report func()) (*tlog.Log, error) {
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(report)
		}
		wg.Wait()
		return nil, errors.New("refused")
	}
	r.start(t, testParams(t, "events.db"), bootNow, d)
	if renames != 1 {
		t.Errorf("%d writes of the fault file, want 1", renames)
	}
	if got := r.text(); got != bootNow+"\n" {
		t.Errorf("fault file %q, want the boot id", got)
	}
}

// T-S-38: a failed write of the fault file gives one log line with no path,
// and the start goes on.
func TestTS38_FailedFaultWriteIsLoggedOnce(t *testing.T) {
	r := newFaultRig(t)
	hookSteps(t).set(func(step, name string) bool { return step == "sync" && strings.HasPrefix(name, faultName) })
	d := r.o.deps()
	went := false
	d.openLog = func(_ *os.Root, _ string, report func()) (*tlog.Log, error) {
		report()
		report()
		went = true
		return nil, errors.New("refused")
	}
	if line := r.start(t, testParams(t, "events.db"), bootNow, d); line != "" || !went {
		t.Errorf("after the failed write: line %q, call went on %v; want none, true", line, went)
	}
	got := r.log.String()
	if n := strings.Count(got, "sync fault file cannot be written"); n != 1 || strings.Contains(got, r.runtime) {
		t.Errorf("%d error lines, path in log %v: %q; want 1, false", n, strings.Contains(got, r.runtime), got)
	}
	if got := r.text(); got != "" {
		t.Errorf("fault file %q, want none", got)
	}
}

// T-S-38: serveOn gives the start the boot check and the runtime directory
// of its content.
func TestTS38_ServeOnPassesTheBootCheckToTheStart(t *testing.T) {
	https, plain, ca := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
	oldLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(oldLog) })
	fenceCache(t)
	var got startParams
	sm := *seamsOf(t)
	sm.serveSetup = func(p startParams) (startParams, startDeps) {
		got = p
		return tempState(t, cfg), realDeps
	}
	sm.waitStop = func(context.Context) {}
	serveOn(sm, cfg, content{bootCheck: true, runtimeDir: "/run/phantom"}, io.Discard, io.Discard)
	if !got.BootCheck || got.RuntimeDir != "/run/phantom" {
		t.Errorf("start got check %v, directory %q; want true, %q", got.BootCheck, got.RuntimeDir, "/run/phantom")
	}
}

// T-S-38: run gives serve the value of RUNTIME_DIRECTORY and turns the boot
// check on. A variable that occurs more than one time gives no directory, so
// the start refuses.
func TestTS38_RunPassesTheRuntimeDirectory(t *testing.T) {
	for name, c := range map[string]struct {
		env  []string
		want string
	}{
		"set":                {[]string{"RUNTIME_DIRECTORY=/run/phantom"}, "/run/phantom"},
		"empty":              {[]string{"RUNTIME_DIRECTORY="}, ""},
		"unset":              {[]string{"OTHER=1"}, ""},
		"repeated":           {[]string{"RUNTIME_DIRECTORY=/run/phantom", "RUNTIME_DIRECTORY=/run/phantom"}, ""},
		"twice, other value": {[]string{"RUNTIME_DIRECTORY=/run/a", "RUNTIME_DIRECTORY=/run/b"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var got content
			old := serve
			t.Cleanup(func() { serve = old })
			serve = func(_ *config.Config, c content, _, _ io.Writer) int { got = c; return 0 }
			var o, e strings.Builder
			args := []string{writeFile(t, contentBody(t, ""))}
			env := append([]string{"CKPT_TOKEN=" + strings.Repeat("t", 32)}, c.env...)
			if code := run(args, env, &o, &e); code != 0 {
				t.Fatalf("exit %d, stderr %q", code, e.String())
			}
			if !got.bootCheck || got.runtimeDir != c.want {
				t.Errorf("serve got check %v, directory %q; want true, %q", got.bootCheck, got.runtimeDir, c.want)
			}
		})
	}
}
