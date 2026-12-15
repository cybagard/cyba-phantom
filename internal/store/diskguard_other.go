//go:build !linux

package store

import "syscall"

// fsUnit returns the size of one block count of st. On these systems it is
// the fundamental block size.
func fsUnit(st *syscall.Statfs_t) uint64 { return uint64(st.Bsize) }
