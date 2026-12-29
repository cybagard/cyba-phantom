package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/tlog"
	"github.com/cybagard/cyba-phantom/internal/tlog/verifier"
)

// The fixed lines of phantom key retire. A line has no path, no file byte and
// no key text.
const (
	retireUsage      = "usage: phantom key retire <config-path>"
	retireNotOwner   = "phantom: key retire: run as the owner of the state directory"
	retireStateLine  = "phantom: key retire: the state directory cannot be opened"
	retireRunsLine   = "phantom: key retire: a sensor runs on this state directory"
	retireLockLine   = "phantom: key retire: the store lock cannot be taken"
	retireOriginLine = "phantom: key retire: a part names another origin;" +
		" set tlog.origin back to the old origin first"
	retirePartLine = "phantom: key retire: a key part or the signer state" +
		" cannot be read"
)

// retireDeleteDays is the number of days from the retire to the delete-by
// date. After it, each raw address in the retired database is older than 7
// days, the raw address limit.
const retireDeleteDays = 7

// retireRoot is the state directory of the retire. Only tests change it.
var retireRoot = stateDir

// retireEUID gives the effective user id. Only tests change it.
var retireEUID = os.Geteuid

// retireNow gives the time of the run. Only tests change it. time.Now is a
// wall use: the command runs with no store and no S. It dates the retire
// record, the retired directory and the printed delete date.
var retireNow = time.Now

// stateFileRule is the rule of checkpoint.state: one regular file. It has the
// type and size rule of the signer state, and no owner rule.
var stateFileRule = safefile.Rule{
	Type: safefile.Regular, Owner: safefile.OwnerAny,
	MaxSize: verifier.MaxNoteSize,
}

// keyCommand runs the key commands. The caller gives the arguments after
// "key". Each form other than "retire <config-path>" is a usage error.
func keyCommand(args, env []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "retire" || args[1] == "" ||
		strings.HasPrefix(args[1], "-") {
		fmt.Fprintln(stderr, retireUsage)
		return 2
	}
	return retire(retireRoot, args[1], env, stdout, stderr)
}

// retire runs phantom key retire for the state directory dir. It reads the
// config with LoadPaths only, so it needs no *_env variable and holds no
// *config.Config. It opens no database. It can make an absent store.lock, and
// after the origin check it makes the record in retired/. It returns the exit
// code: 0, or 1 for each refusal.
func retire(dir, cfgPath string, env []string, stdout, stderr io.Writer) int {
	paths, err := config.LoadPaths(cfgPath, env, netFor(true))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		fmt.Fprintln(stderr, retireStateLine)
		return 1
	}
	defer root.Close()
	// The owner check comes before the lock, so a refused user makes no file.
	if !ownsState(root) {
		fmt.Fprintln(stderr, retireNotOwner)
		return 1
	}
	lock, err := lockStore(root)
	if err != nil {
		if errors.Is(err, errSensorRuns) {
			fmt.Fprintln(stderr, retireRunsLine)
		} else {
			fmt.Fprintln(stderr, retireLockLine)
		}
		return 1
	}
	defer lock.Close()
	pub, ok := checkOrigin(root, paths.TLogOrigin, stderr)
	if !ok {
		return 1
	}
	now := retireNow()
	name, moved, line := recordRetire(root, paths.TLogOrigin, pub, now, retireList(paths))
	if line != "" {
		fmt.Fprintln(stderr, line)
		return 1
	}
	fmt.Fprintf(stdout, "old origin: %s\n", paths.TLogOrigin)
	if pub.Present {
		fmt.Fprintf(stdout, "retired public key: %s\n", pub.VKey)
		fmt.Fprintf(stdout, "retired key hash: %08x\n", pub.Hash)
	} else {
		fmt.Fprintln(stdout, "retired public key: absent")
	}
	fmt.Fprintf(stdout, "retired directory: retired/%s\n", name)
	for _, l := range moved {
		fmt.Fprintln(stdout, l)
	}
	fmt.Fprintln(stdout, "set a new tlog.origin before the next start")
	by := now.UTC().AddDate(0, 0, retireDeleteDays)
	fmt.Fprintf(stdout, "delete the retired database by: %s\n", by.Format(time.DateOnly))
	return 0
}

// ownsState reports whether the effective user is the owner of the state
// directory. The user root has no exception.
func ownsState(root *os.Root) bool {
	fi, err := root.Stat(".")
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Uid) == uint64(retireEUID())
}

// originParts are the parts that can name an origin below one directory.
// They are the key, the public key file and the first line of checkpoint.state.
type originParts struct {
	key, vkey tlog.KeyPart
	first     string
	has       bool // checkpoint.state is present
}

// readOriginParts reads the parts below root. An absent part is skipped.
func readOriginParts(root *os.Root) (p originParts, err error) {
	p.key, p.vkey, err = tlog.ReadKeyParts(root)
	if err != nil {
		return p, err
	}
	p.first, p.has, err = stateOrigin(root)
	return p, err
}

// names reports whether each present part names origin.
func (p originParts) names(origin string) bool {
	return (!p.key.Present || p.key.Name == origin) &&
		(!p.vkey.Present || p.vkey.Name == origin) &&
		(!p.has || p.first == origin)
}

// openPending opens retired/pending with the rule of the retired directory. It
// returns nil with no error when retired/ or pending is absent.
func openPending(root *os.Root) (*os.Root, error) {
	rd, err := safefile.OpenRoot(root, "retired", retiredDirRule)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	pd, err := safefile.OpenRoot(rd, "pending", retiredDirRule)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return pd, err
}

// checkOrigin reads the parts that can name an origin. They are the key, the
// public key file and the first line of checkpoint.state. It reads them at the
// state directory and in retired/pending. An earlier run moves the public key
// file and checkpoint.state there. A key there is read too, but no run moves
// it there. It skips a part that is absent. It never reads retire.txt.
// It writes one fixed line and returns false in three cases. One case is a
// present part that names another origin. One is a part that cannot be read.
// One is a retired/ or pending that breaks the rule of the retired directory.
// Else it returns the public key part to print. That is the key if it is
// present. Else it is the public key file at the state directory. Else it is
// the one in pending, else a part with Present false.
func checkOrigin(root *os.Root, origin string, stderr io.Writer) (tlog.KeyPart, bool) {
	src, err := readOriginParts(root)
	if err != nil {
		fmt.Fprintln(stderr, retirePartLine)
		return tlog.KeyPart{}, false
	}
	var moved originParts
	pd, err := openPending(root)
	if err != nil {
		fmt.Fprintln(stderr, retireDirLine)
		return tlog.KeyPart{}, false
	}
	if pd != nil {
		moved, err = readOriginParts(pd)
		pd.Close()
		if err != nil {
			fmt.Fprintln(stderr, retirePartLine)
			return tlog.KeyPart{}, false
		}
	}
	if !src.names(origin) || !moved.names(origin) {
		fmt.Fprintln(stderr, retireOriginLine)
		return tlog.KeyPart{}, false
	}
	switch {
	case src.key.Present:
		return src.key, true
	case src.vkey.Present:
		return src.vkey, true
	}
	return moved.vkey, true
}

// stateOrigin returns the first line of checkpoint.state. The has result
// is false when the file is absent. A file with no LF, or an empty first
// line, is an error.
func stateOrigin(root *os.Root) (first string, has bool, err error) {
	b, err := safefile.ReadFile(root, "checkpoint.state", stateFileRule)
	if errors.Is(err, safefile.ErrExamine) && errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	line, _, found := bytes.Cut(b, []byte{'\n'})
	if !found || len(line) == 0 {
		return "", false, errors.New("no first line")
	}
	return string(line), true, nil
}
