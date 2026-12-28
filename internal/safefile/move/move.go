//go:build unix

// Package move moves a file or a directory to another parent directory below
// a root. It never replaces an entry at the target (SEC-44).
package move

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/safefile/internal/seam"
)

// The steps of a move. Each one is the Step field of an *Error.
var (
	ErrOpen        = errors.New("safefile: move: directory cannot be opened")
	ErrExist       = errors.New("safefile: move: target exists")
	ErrExdev       = errors.New("safefile: move: target is on another file system")
	ErrBusy        = errors.New("safefile: move: entry is busy")
	ErrRename      = errors.New("safefile: move: entry cannot be renamed")
	ErrDirSync     = errors.New("safefile: move: directory cannot be synced")
	ErrUnsupported = errors.New("safefile: move: not supported on this system")
)

// ErrMayBeRenamed is not a step. An *Error matches it when the entry can
// already be at the target. The rename and the directory syncs match it.
var ErrMayBeRenamed = errors.New("safefile: move: entry may be moved")

// Error is the failure of one step of a move. Its text is the fixed text of
// the step and holds no path.
type Error struct {
	Step  error // one of the step values
	Cause error // the cause of the failure, or nil
}

// Error gives the fixed text of the step.
func (e *Error) Error() string { return e.Step.Error() }

// Unwrap gives the step, the cause and, when it applies, ErrMayBeRenamed.
func (e *Error) Unwrap() []error {
	errs := []error{e.Step}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	if e.Step == ErrRename || e.Step == ErrDirSync {
		errs = append(errs, ErrMayBeRenamed)
	}
	return errs
}

// renameNoReplace renames from in the directory src to to in the directory
// dst. It never replaces an entry. A system with no such call leaves it nil.
var renameNoReplace func(src, dst *os.File, from, to string) error

// split gives the parent directory and the last part of name. It gives false
// for a part that is empty, "." or "..". An empty name has an empty part.
func split(name string) (dir, base string, ok bool) {
	ps := strings.Split(name, "/")
	for _, p := range ps {
		if p == "" || p == "." || p == ".." {
			return "", "", false
		}
	}
	dir = "."
	if len(ps) > 1 {
		dir = strings.Join(ps[:len(ps)-1], "/")
	}
	return dir, ps[len(ps)-1], true
}

// step runs the Step hook, if one is set. A hook error that is not seam.Crash
// gives an *Error with the step err. seam.Crash is returned as it is.
func step(h *seam.Hooks, err error, name, arg string) error {
	if h == nil || h.Step == nil {
		return nil
	}
	herr := h.Step(name, arg)
	if herr == nil || errors.Is(herr, seam.Crash) {
		return herr
	}
	return &Error{Step: err, Cause: herr}
}

// parent is an open parent directory.
type parent struct {
	root  *os.Root // the directory
	owned bool     // the move closes root
	f     *os.File // the directory, for the rename call
}

func (p *parent) close() {
	if p == nil {
		return
	}
	_ = p.f.Close()
	if p.owned {
		_ = p.root.Close()
	}
}

// openParent opens the parent directory of name one part at a time. The rule
// also runs on the root itself.
func openParent(h *seam.Hooks, root *os.Root, name, dir string, r safefile.Rule) (*parent, error) {
	if err := step(h, ErrOpen, "open", dir); err != nil {
		return nil, err
	}
	fail := func(err error) (*parent, error) { return nil, &Error{Step: ErrOpen, Cause: err} }
	if err := safefile.CheckParents(root, name, r); err != nil {
		return fail(err)
	}
	p := &parent{root: root}
	if dir != "." {
		sub, err := safefile.OpenRoot(root, dir, r)
		if err != nil {
			return fail(err)
		}
		p.root, p.owned = sub, true
	}
	f, err := p.root.Open(".")
	if err != nil {
		p.close()
		return fail(err)
	}
	p.f = f
	return p, nil
}

// checkSource refuses a link and any type but a regular file or a directory.
// The rename does not follow a link at the last part: it moves the link.
func checkSource(p *parent, base string) error {
	fi, err := p.root.Lstat(base)
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	switch {
	case err != nil:
		return &safefile.Error{Reason: safefile.ErrExamine, Cause: err}
	case fi.Mode()&fs.ModeSymlink != 0:
		return &safefile.Error{Reason: safefile.ErrSymlink}
	case !fi.IsDir() && !fi.Mode().IsRegular():
		return &safefile.Error{Reason: safefile.ErrType}
	}
	return nil
}

// classify gives the error of a failed rename call. It keeps only the system
// error, so the error holds no path.
func classify(err error) error {
	var pe *os.LinkError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	st := ErrRename
	switch {
	case errors.Is(err, syscall.EXDEV):
		st = ErrExdev
	case errors.Is(err, syscall.EBUSY):
		st = ErrBusy
	case errors.Is(err, fs.ErrExist):
		st = ErrExist
	}
	return &Error{Step: st, Cause: err}
}

// Move moves the file or directory from to the name to, below root. Each name
// has one part or more. A name with an empty part, "." or ".." gives
// safefile.ErrName, and a nil root gives safefile.ErrRule. Both are
// *safefile.Error values.
//
// Each parent opens one part at a time with the directory rule dir, as
// safefile.OpenRoot does. The rule runs on the root too. A link at a parent
// part gives safefile.ErrSymlink inside an *Error with the step ErrOpen. A
// link at from gives safefile.ErrSymlink, and a type that is not a
// regular file or a directory gives safefile.ErrType. Nothing moves. A
// process of the same user can still swap the source between this check and
// the rename. The swapped entry then moves, and a link is moved, not followed.
//
// One renameat2 call with RENAME_NOREPLACE then moves the entry. An existing
// target gives the step ErrExist, also an empty directory. EXDEV and EBUSY
// give ErrExdev and ErrBusy. Another failure gives ErrRename. The call then
// syncs the source parent and the target parent with safefile.SyncFile. It
// syncs the two directories that the rename used. A failed sync gives
// ErrDirSync.
//
// An error at ErrRename or ErrDirSync matches ErrMayBeRenamed. A step error
// holds no path. A Step hook runs before each parent open ("open"), the
// rename ("rename") and each sync ("sync"). A hook error fails the step.
// seam.Crash returns at once, with no later step.
//
// On a system with no renameat2, Move gives ErrUnsupported and moves nothing.
func Move(root *os.Root, from, to string, dir safefile.Rule) error {
	if root == nil {
		return &safefile.Error{Reason: safefile.ErrRule}
	}
	fdir, fbase, ok1 := split(from)
	tdir, tbase, ok2 := split(to)
	if !ok1 || !ok2 {
		return &safefile.Error{Reason: safefile.ErrName}
	}
	if renameNoReplace == nil {
		return &Error{Step: ErrUnsupported}
	}
	h := seam.Current()
	src, err := openParent(h, root, from, fdir, dir)
	if err != nil {
		return err
	}
	defer src.close()
	dst, err := openParent(h, root, to, tdir, dir)
	if err != nil {
		return err
	}
	defer dst.close()
	if err := checkSource(src, fbase); err != nil {
		return err
	}
	if err := step(h, ErrRename, "rename", from); err != nil {
		return err
	}
	if err := renameNoReplace(src.f, dst.f, fbase, tbase); err != nil {
		return classify(err)
	}
	// Sync the parents that the rename used, not a new walk by name.
	var out error
	for _, s := range []struct {
		f    *os.File
		name string
	}{{src.f, fdir}, {dst.f, tdir}} {
		err := safefile.SyncFile(s.f, s.name)
		if errors.Is(err, seam.Crash) {
			return err
		}
		if err != nil && out == nil {
			out = &Error{Step: ErrDirSync, Cause: err}
		}
	}
	return out
}
