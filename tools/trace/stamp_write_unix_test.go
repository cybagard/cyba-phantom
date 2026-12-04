//go:build unix

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

var manifestSteps = []string{"remove", "create", "write", "sync", "close", "rename", "dirsync"}

// staleSpec gives a stamped spec dir whose next --write changes the manifest.
func staleSpec(t *testing.T) (dir, old string) {
	t.Helper()
	dir = newSpec(t)
	writeFile(t, dir, "01-prd.md", "changed\n")
	return dir, readSpec(t, dir, "manifest.json")
}

func wantNoTemp(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, manifestTemp)); err == nil {
		t.Errorf("%s is left in the spec dir", manifestTemp)
	}
}

// T-S-38 (SEC-44): the write syncs the temp file, renames it, then syncs the
// directory.
func TestTS38ManifestWriteSyncsFileRenamesThenSyncsDirectory(t *testing.T) {
	dir, _ := staleSpec(t)
	var got []string
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		got = append(got, step)
		return nil
	}})
	if _, err := runStamp(dir, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, manifestSteps) {
		t.Errorf("steps %v, want %v", got, manifestSteps)
	}
}

// T-S-38 (SEC-44): a crash at each step leaves the old or the new manifest. The
// next write passes, removes the temp file, and the check has no finding.
func TestTS38ManifestCrashLeavesOldOrNewThenWriteRecovers(t *testing.T) {
	for _, crashAt := range manifestSteps {
		t.Run(crashAt, func(t *testing.T) {
			dir, old := staleSpec(t)
			at := crashAt
			safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
				if step == at {
					return safefiletest.Crash
				}
				return nil
			}})
			if _, err := runStamp(dir, true); err == nil {
				t.Fatal("a crash gave no error")
			}
			crashed := readSpec(t, dir, "manifest.json")
			at = ""
			if got, err := runStamp(dir, true); err != nil || len(got) != 0 {
				t.Fatalf("second write: findings %v, err %v", got, err)
			}
			fresh := readSpec(t, dir, "manifest.json")
			if crashed != old && crashed != fresh {
				t.Errorf("manifest after the crash is a part: %q", crashed)
			}
			wantNoTemp(t, dir)
			if got, err := runStamp(dir, false); err != nil || len(got) != 0 {
				t.Errorf("check after the write: findings %v, err %v", got, err)
			}
		})
	}
}

// T-S-38 (SEC-44): a failed step from remove to rename keeps the old manifest
// and leaves no temp file. The error names the typed dir.
func TestTS38ManifestFailedStepBeforeRenameKeepsOldManifest(t *testing.T) {
	for _, failAt := range manifestSteps[:6] {
		t.Run(failAt, func(t *testing.T) {
			dir, old := staleSpec(t)
			safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
				if step == failAt {
					return syscall.EIO
				}
				return nil
			}})
			_, err := runStamp(dir, true)
			want := "stamp: cannot write " + dir + "/manifest.json: input/output error"
			if err == nil || err.Error() != want {
				t.Errorf("err %v, want %q", err, want)
			}
			if got := readSpec(t, dir, "manifest.json"); got != old {
				t.Errorf("manifest changed: %q", got)
			}
			wantNoTemp(t, dir)
		})
	}
}

// T-S-38 (SEC-44): a failed directory sync gives an error. The new manifest can
// be in place.
func TestTS38ManifestFailedDirectorySyncGivesError(t *testing.T) {
	dir, old := staleSpec(t)
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if step == "dirsync" {
			return syscall.EIO
		}
		return nil
	}})
	_, err := runStamp(dir, true)
	if err == nil || !strings.HasSuffix(err.Error(), ": input/output error") {
		t.Errorf("err %v, want the directory sync error", err)
	}
	if got := readSpec(t, dir, "manifest.json"); got == old {
		t.Error("the rename did not run before the directory sync")
	}
}

// T-S-38 (SEC-44): a symlink at the temp name is not followed. The write
// removes it and does not stamp it.
func TestTS38ManifestWriteDoesNotFollowSymlinkAtTempName(t *testing.T) {
	dir, _ := staleSpec(t)
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, manifestTemp)); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if got, err := runStamp(dir, true); err != nil || len(got) != 0 {
		t.Fatalf("write: findings %v, err %v", got, err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "keep\n" {
		t.Errorf("symlink target changed: %q", got)
	}
	wantNoTemp(t, dir)
	if got, err := runStamp(dir, false); err != nil || len(got) != 0 {
		t.Errorf("check after the write: findings %v, err %v", got, err)
	}
}

// T-S-38 (SEC-44): in check mode, a file at the temp name is a finding.
func TestTS38CheckReportsFileAtTempName(t *testing.T) {
	dir := newSpec(t)
	writeFile(t, dir, manifestTemp, "x\n")
	got, err := runStamp(dir, false)
	if err != nil || len(got) != 1 || !strings.Contains(got[0], "is not stamped") {
		t.Errorf("findings %q, err %v, want one not-stamped finding", got, err)
	}
}
