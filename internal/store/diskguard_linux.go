package store

import "syscall"

// fsUnit returns the size of one block count of st. On Linux it is the
// fragment size: statfs(2) gives the counts in it.
func fsUnit(st *syscall.Statfs_t) uint64 { return uint64(st.Frsize) }
