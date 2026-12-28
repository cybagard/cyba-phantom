package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"regexp"

	"github.com/cybagard/cyba-phantom/internal/safefile"
)

// The fixed lines of a start that the retired directory refuses. A line has no
// path, no origin and no error text.
const (
	retiredPendingLine = "phantom: a retire is pending; run phantom key retire again"
	retiredOriginLine  = "phantom: tlog.origin is retired; set a new tlog.origin"
	retiredUnsafeLine  = "phantom: retired directory or origins file is not safe"
)

// retiredOriginLine1 is one line of the origins file: the tlog.origin
// characters, 1 to 128 bytes.
var retiredOriginLine1 = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)

// retiredDirRule is the rule for the retired directory. Only the owner can
// use it.
var retiredDirRule = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelf, Forbid: 0o077}

// retiredOriginsRule is the rule for the origins file. It is one regular
// file with one link. The owner is the process user. The mode is 0600. The
// size is at most 64 KiB.
var retiredOriginsRule = safefile.Rule{
	Type: safefile.Regular, Owner: safefile.OwnerSelf, Exact: 0o600,
	OneLink: true, MaxSize: 64 << 10,
}

// checkRetired reads retired/ below root. It gives the fixed line of a refused
// start, or "" when the start can continue. With no retired directory, it
// does not refuse. It does not refuse a retired directory with no pending entry
// and no origins file. A pending entry of any type refuses. Each other error
// refuses.
func checkRetired(root *os.Root, origin string) string {
	dir, err := safefile.OpenRoot(root, "retired", retiredDirRule)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		return retiredUnsafeLine
	}
	defer dir.Close()
	if _, err := dir.Lstat("pending"); err == nil {
		return retiredPendingLine
	} else if !errors.Is(err, fs.ErrNotExist) {
		return retiredUnsafeLine
	}
	data, err := safefile.ReadFile(dir, "origins", retiredOriginsRule)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		return retiredUnsafeLine
	}
	// A file with no byte, or a last line with no LF, is not a record that the
	// retire wrote. So both refuse.
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return retiredUnsafeLine
	}
	found := false
	for _, l := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		if !retiredOriginLine1.Match(l) {
			return retiredUnsafeLine
		}
		found = found || string(l) == origin
	}
	if found {
		return retiredOriginLine
	}
	return ""
}
