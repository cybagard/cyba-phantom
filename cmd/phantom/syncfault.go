package main

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cybagard/cyba-phantom/internal/safefile"
)

// After a failed fsync of the log, Linux can mark the pages clean. A later
// fsync in the same boot can then pass for data that is not on disk. So the
// sensor writes the boot id to a fault file in its runtime directory. A start
// in the same boot refuses (SEC-44). A host restart clears the directory.

const (
	faultName = "sync-fault" // the fault file in the runtime directory
	faultMax  = 64           // the largest size of the fault file in bytes

	// runtimeEnv is the variable that systemd sets for RuntimeDirectory.
	runtimeEnv = "RUNTIME_DIRECTORY"

	// The fixed lines of a refused start. No line has a path or a value from
	// the environment or from a file. Each cause has one line:
	//   - RUNTIME_DIRECTORY is unset, empty or repeated: lineEnv.
	//   - The runtime path is not one clean absolute path: lineRuntime. The
	//     same line is for "/" or a part that does not open, or a path that
	//     the rule refuses.
	//   - The boot id cannot be read, or is not valid: lineBootID.
	//   - The fault file has the boot id of this boot: lineRestart.
	//   - The fault file is not valid (text, size, mode, owner, link, type,
	//     link count): lineFault. The same line is for a file that cannot be
	//     read, and for an old file that cannot be removed.
	lineRestart = "phantom: the log had a sync error in this boot; restart the host"
	lineFault   = "phantom: the sync fault file is not valid, cannot be read, or cannot be removed"
	lineBootID  = "phantom: the boot id of the host cannot be read or is not valid"
	lineEnv     = "phantom: RUNTIME_DIRECTORY is not set, is empty, or is set more than once"
	lineRuntime = "phantom: the runtime directory is not valid or does not open"
)

var (
	// The runtime directory is a directory of the sensor user. Group and other
	// have no access: a foreign file there could stop the write of the fault.
	runtimeRule       = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelf, Forbid: 0o077}
	runtimeParentRule = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerAny}
	faultRule         = safefile.Rule{
		Type: safefile.Regular, Owner: safefile.OwnerSelf, Exact: 0o600, OneLink: true, MaxSize: faultMax,
	}
	// A systemd runtime directory is on tmpfs, so the write needs no directory
	// sync.
	faultWrite = safefile.WriteRule{Mode: 0o600, Temp: safefile.TempFixed, NoDirSync: true, Dir: runtimeRule}
)

// envValue returns the value of key in env, or "". A key that occurs more than
// one time gives "", as the config loader refuses a repeated variable.
func envValue(env []string, key string) string {
	v, n := "", 0
	for _, e := range env {
		if rest, ok := strings.CutPrefix(e, key+"="); ok {
			v, n = rest, n+1
		}
	}
	if n > 1 {
		return ""
	}
	return v
}

// bootFault writes the fault file. The report method is safe to call from more
// than one goroutine. It writes the file one time.
type bootFault struct {
	dir  *os.Root // the runtime directory
	boot string   // the boot id of this boot
	lg   *slog.Logger
	once sync.Once
}

// report writes the fault file with the boot id. A failed write gives one log
// line with no path. The process goes on. The log and the checkpointer stop on
// a failed sync, but the rewrite of a public key file only warns.
func (f *bootFault) report() {
	f.once.Do(func() {
		if err := safefile.Replace(f.dir, faultName, []byte(f.boot+"\n"), faultWrite); err != nil {
			f.lg.Error("sync fault file cannot be written")
		}
	})
}

// faultReport returns the report function for tlog, or nil without a check.
func (s *storePart) faultReport() func() {
	if s.fault == nil {
		return nil
	}
	return s.fault.report
}

// checkBoot runs the boot check before the first call of tlog. With BootCheck
// false it does nothing. Else it sets s.bootLine to the fixed line of a refused
// start, or it sets s.fault. A start with no runtime directory is refused.
func (s *storePart) checkBoot(p startParams, d startDeps, lg *slog.Logger) {
	if !p.BootCheck {
		return
	}
	if p.RuntimeDir == "" {
		s.bootLine = lineEnv
		return
	}
	dir, err := openRuntimeDir(p.RuntimeDir)
	if err != nil {
		s.bootLine = lineRuntime
		return
	}
	boot, err := d.bootID()
	if err != nil || !validBootID(boot) {
		dir.Close()
		s.bootLine = lineBootID
		return
	}
	if s.bootLine = clearFault(dir, boot, lg); s.bootLine != "" {
		dir.Close()
		return
	}
	s.fault = &bootFault{dir: dir, boot: boot, lg: lg}
}

// openRuntimeDir opens the runtime directory. The path must be one absolute
// path in its clean form. A link in any part of it is an error. Only the last
// part must have the owner and the mode of runtimeRule: its parents are
// system directories.
func openRuntimeDir(p string) (*os.Root, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.Contains(p, ":") {
		return nil, errors.New("runtime directory is not one absolute path")
	}
	top, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer top.Close()
	parent, base := filepath.Split(p)
	up := top
	if parent = strings.Trim(parent, "/"); parent != "" {
		if up, err = safefile.OpenRoot(top, parent, runtimeParentRule); err != nil {
			return nil, err
		}
		defer up.Close()
	}
	return safefile.OpenRoot(up, base, runtimeRule)
}

// clearFault reads the fault file of dir. It returns the refusal line, or "".
// A file of this boot gives lineRestart. A file that is not valid, or that
// cannot be read, gives lineFault. A file of an earlier boot is removed. If
// the remove fails, the line is lineFault.
func clearFault(dir *os.Root, boot string, lg *slog.Logger) string {
	b, err := safefile.ReadFile(dir, faultName, faultRule)
	if errors.Is(err, safefile.ErrExamine) && errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		return lineFault
	}
	old, ok := strings.CutSuffix(string(b), "\n")
	if !ok || !validBootID(old) {
		return lineFault
	}
	if old == boot {
		return lineRestart
	}
	if err := dir.Remove(faultName); err != nil {
		return lineFault
	}
	lg.Info("sync fault file of an earlier boot removed")
	return ""
}

// validBootID tells if s has the form of a boot id: a UUID with lower-case
// hexadecimal digits.
func validBootID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !('0' <= c && c <= '9' || 'a' <= c && c <= 'f'):
			return false
		}
	}
	return true
}
