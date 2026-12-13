//go:build !linux

package main

import (
	"os"
	"testing"
)

// diskRoot makes a state directory below the temporary directory of the test.
// The test cleanup removes it.
func diskRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

// stateRoot makes the state directory of tempState on the disk. Only Linux has
// the memory filesystem that memoryRoot needs.
func stateRoot(t *testing.T) string { return diskRoot(t) }

// requireTmpfs skips the test. The check runs only on Linux. On other systems
// the test skips.
func requireTmpfs(t *testing.T, _ string) {
	t.Helper()
	t.Skip("the 250 ms test needs a tmpfs state directory; it runs only on Linux")
}
