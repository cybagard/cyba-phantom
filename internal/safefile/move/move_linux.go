//go:build linux

package move

import (
	"os"

	"golang.org/x/sys/unix"
)

func init() { renameNoReplace = renameat2 }

// renameat2 renames from in the directory src to to in the directory dst. The
// flag RENAME_NOREPLACE makes it fail when an entry is at to.
func renameat2(src, dst *os.File, from, to string) error {
	sc, err := src.SyscallConn()
	if err != nil {
		return err
	}
	dc, err := dst.SyscallConn()
	if err != nil {
		return err
	}
	var inner, rerr error
	err = sc.Control(func(s uintptr) {
		inner = dc.Control(func(d uintptr) {
			rerr = unix.Renameat2(int(s), from, int(d), to, unix.RENAME_NOREPLACE)
		})
	})
	if err != nil {
		return err
	}
	if inner != nil {
		return inner
	}
	return rerr
}
