package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/safefile/move"
	"github.com/cybagard/cyba-phantom/internal/tlog"
)

// The fixed lines of the retire record. A line has no path other than the
// fixed names, and no error text.
const (
	retireDirLine = "phantom: key retire: the directory retired/ cannot be" +
		" used safely or written"
	retireOriginsLine = "phantom: key retire: the record retired/origins" +
		" cannot be read, or it cannot take another origin"
	retireDoneLine = "phantom: key retire: this origin is already in the" +
		" record retired/origins"
	retireNameLine = "phantom: key retire: retired/ has no free name for" +
		" today; retired/pending stays"
)

// retireMaxName is the highest number of a retired directory name for one day.
const retireMaxName = 99

// stateSyncRule is the rule for the sync of the state directory: its owner is
// the process user.
var stateSyncRule = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelf}

// retireWrite is the rule for the files of the record.
var retireWrite = safefile.WriteRule{Mode: 0o600, Temp: safefile.TempFixed, Dir: retiredDirRule}

// parseOrigins parses the content of retired/origins with the rules of the
// start check. It returns the origins in order and whether the content is
// valid. A file with no byte, or a last line with no LF, is not valid.
func parseOrigins(data []byte) ([]string, bool) {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, false
	}
	var out []string
	for start, i := 0, 0; i < len(data); i++ {
		if data[i] != '\n' {
			continue
		}
		if !retiredOriginLine1.Match(data[start:i]) {
			return nil, false
		}
		out = append(out, string(data[start:i]))
		start = i + 1
	}
	return out, true
}

// recordRetire makes retired/pending, adds the origin to retired/origins and
// writes retire.txt. The origin goes first. After the origins write, a resume
// with a changed origin keeps the old origin. Then it does the moves of the
// list into retired/pending and renames retired/pending to retired/<date>. It
// returns the name of the new directory and the line of each entry. A refusal
// gives its fixed line instead. A failure after a change leaves
// retired/pending. When it exists, the run resumes into it. It keeps
// retire.txt and never reads it.
func recordRetire(root *os.Root, origin string, pub tlog.KeyPart, now time.Time, list []retireEntry) (string, []string, string) {
	rd, err := openOrMake(root, "retired", stateSyncRule)
	if err != nil {
		return "", nil, retireDirLine
	}
	defer rd.Close()
	data, err := safefile.ReadFile(rd, "origins", retiredOriginsRule)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", nil, retireOriginsLine
	}
	known, ok := parseOrigins(data)
	if err == nil && !ok {
		return "", nil, retireOriginsLine
	}
	has := slices.Contains(known, origin)
	_, perr := rd.Lstat("pending")
	resume := perr == nil
	if perr != nil && !errors.Is(perr, fs.ErrNotExist) {
		return "", nil, retireDirLine
	}
	if !resume && has {
		return "", nil, retireDoneLine
	}
	if !has && int64(len(data)+len(origin)+1) > retiredOriginsRule.MaxSize {
		return "", nil, retireOriginsLine
	}
	pd, err := openOrMake(rd, "pending", retiredDirRule)
	if err != nil {
		return "", nil, retireDirLine
	}
	defer pd.Close()
	if !has {
		err = safefile.Replace(rd, "origins", append(data, origin+"\n"...), retireWrite)
		if err != nil {
			return "", nil, retireOriginsLine
		}
	}
	err = safefile.CreateNew(pd, "retire.txt", retireText(origin, pub, now), retireWrite)
	if err != nil && !errors.Is(err, safefile.ErrExist) {
		return "", nil, retireDirLine
	}
	lines, line := moveEntries(root, pd, list, pub)
	if line != "" {
		return "", nil, line
	}
	name, line := finishRetire(rd, now)
	return name, lines, line
}

// openOrMake opens the directory name below root with the rule of the retired
// directory. When it is absent, it makes it with mode 0700 and syncs root.
// The parent rule is the check of root for that sync. The state directory is
// not a retired directory, so it has no mode rule.
func openOrMake(root *os.Root, name string, parent safefile.Rule) (*os.Root, error) {
	d, err := safefile.OpenRoot(root, name, retiredDirRule)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return d, err
	}
	if err := root.Mkdir(name, 0o700); err != nil {
		return nil, err
	}
	if d, err = safefile.OpenRoot(root, name, retiredDirRule); err != nil {
		return nil, err
	}
	if err := safefile.SyncDir(root, ".", parent); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// retireText is the content of retire.txt. It has no private key text.
func retireText(origin string, pub tlog.KeyPart, now time.Time) []byte {
	s := "origin " + origin + "\ntime " + now.UTC().Format(time.RFC3339) + "\n"
	if pub.Present {
		s += "public key " + pub.VKey + "\n" + fmt.Sprintf("key hash %08x\n", pub.Hash)
	} else {
		s += "public key absent\n"
	}
	return []byte(s)
}

// finishRetire renames retired/pending to retired/<date> with no replace. An
// existing name moves on to <date>.2 up to <date>.99.
func finishRetire(rd *os.Root, now time.Time) (string, string) {
	date := now.UTC().Format(time.DateOnly)
	for n := 1; n <= retireMaxName; n++ {
		name := date
		if n > 1 {
			name += "." + strconv.Itoa(n)
		}
		err := move.Move(rd, "pending", name, retiredDirRule)
		if err == nil {
			return name, ""
		}
		if !errors.Is(err, move.ErrExist) {
			return "", retireDirLine
		}
	}
	return "", retireNameLine
}
