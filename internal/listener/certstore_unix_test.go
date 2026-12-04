//go:build unix

package listener

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

func TestTS16NewFilesAreMode0600AndNewDirectoriesMode0700(t *testing.T) {
	// Set the umask to 0, so that it does not hide a wrong mode in the code.
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	s, dir := newStore(t)
	mustNil(t, s.Store(context.Background(), "certificates/ca/site/site.key", []byte("k")))
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, filepath.WalkDir(cache, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == cache {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		want := fs.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %o, want %o", p, fi.Mode().Perm(), want)
		}
		return nil
	}))
	if fi, err := os.Lstat(filepath.Join(dir, "acme")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("parent of the cache directory: %v, %v", fi, err)
	}
	// A temporary file does not stay.
	if names, _ := os.ReadDir(filepath.Join(cache, "certificates/ca/site")); len(names) != 1 {
		t.Errorf("key directory has %d names, want 1", len(names))
	}
}

// A value is durable in this order: write of a temporary file in the directory
// of the key, fsync of the file, rename, then fsync of the key directory and of
// each directory above it up to the cache directory.
func TestTS16WriteOrderIsTempFsyncRenameDirectoryFsync(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	const key = "kd/ca/key"
	mustNil(t, s.Store(ctx, key, []byte("old")))
	keyDir := filepath.Join(cache, "kd/ca")
	final := filepath.Join(cache, key)
	holds := func(p, v string) bool {
		b, err := os.ReadFile(p)
		return err == nil && string(b) == v
	}
	// tmpFile returns the temporary file in the key directory, if there is one.
	tmpFile := func() (string, bool) {
		names, _ := os.ReadDir(keyDir)
		for _, n := range names {
			if strings.HasPrefix(n.Name(), tmpPrefix) {
				return filepath.Join(keyDir, n.Name()), true
			}
		}
		return "", false
	}
	// The directories that the three syncs must open, by the name of the sync.
	wantDirs := map[string]fs.FileInfo{}
	for _, n := range []string{"kd/ca", "kd", "."} {
		fi, err := os.Stat(filepath.Join(cache, n))
		mustNil(t, err)
		wantDirs[n] = fi
	}
	var steps []string
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		tmp, ok := tmpFile()
		switch step {
		case "create":
			if ok || !holds(final, "old") {
				t.Error("create: a temporary file is there, or the key lost its value")
			}
		case "write", "sync", "close":
			if !ok || filepath.Base(tmp) != name || !strings.HasPrefix(name, tmpPrefix) || !holds(final, "old") {
				t.Errorf("%s: wrong temporary file or state", step)
			}
			if step != "write" && !holds(tmp, "new") {
				t.Errorf("%s: the temporary file lacks the value", step)
			}
		case "rename":
			if !ok || filepath.Base(tmp) != name || !holds(tmp, "new") || !holds(final, "old") {
				t.Error("rename: wrong names or state")
			}
		case "dirsync":
			if ok || !holds(final, "new") {
				t.Error("directory sync: the temporary file is there, or the key lacks the value")
			}
			if fi, err := os.Stat(filepath.Join(cache, name)); err != nil || wantDirs[name] == nil ||
				!os.SameFile(fi, wantDirs[name]) {
				t.Errorf("directory sync %q: not the expected directory", name)
			}
			step += " " + name
		default:
			t.Errorf("unexpected step %q", step)
		}
		steps = append(steps, step)
		return nil
	}})
	mustNil(t, s.Store(ctx, key, []byte("new")))
	want := []string{"create", "write", "sync", "close", "rename",
		"dirsync kd/ca", "dirsync kd", "dirsync ."}
	if !slices.Equal(steps, want) {
		t.Errorf("steps = %q, want %q", steps, want)
	}
	if !holds(final, "new") {
		t.Error("the key does not hold the new value")
	}
	// The rename target was the key: no other name stays in the key directory.
	if names, err := os.ReadDir(keyDir); err != nil || len(names) != 1 || names[0].Name() != "key" {
		t.Errorf("key directory has the names %v, %v; want only key", names, err)
	}
}

// failText is the text of a failure that a seam returns. It holds a path, so a
// test can see that Store does not copy the text of an inner error.
const failText = "/private/path/to/disk: EIO"

// seamError fails unless err is an *Error with the operation op and the rule
// ruleIO. The text of err holds no path and no key.
func seamError(t *testing.T, err error, op, key string) {
	t.Helper()
	wantError(t, err, op, ruleIO)
	noMarker(t, err, key)
	if err != nil && (strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "EIO")) {
		t.Errorf("error text %q holds the text of the inner error", err)
	}
}

// failStep makes the step fail, with a text that holds a path.
func failStep(t *testing.T, want string) {
	t.Helper()
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if step == want {
			return errors.New(failText)
		}
		return nil
	}})
}

func TestTS16FailedRenameLeavesNoTemporaryFileAndGivesAnError(t *testing.T) {
	s, dir := newStore(t)
	const key = "kd/ca/key"
	mustNil(t, s.Store(context.Background(), key, []byte("old")))
	failStep(t, "rename")
	seamError(t, s.Store(context.Background(), key, []byte("new")), "store", key)
	names, err := os.ReadDir(filepath.Join(dir, "acme/cache/kd/ca"))
	if err != nil || len(names) != 1 || names[0].Name() != "key" {
		t.Errorf("key directory has the names %v, %v; want only key", names, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "acme/cache", key)); err != nil || string(b) != "old" {
		t.Errorf("the key holds %q, %v; want old", b, err)
	}
}

func TestTS16FailedFileSyncFailsStore(t *testing.T) {
	s, dir := newStore(t)
	const key = "kd/ca/key"
	mustNil(t, s.Store(context.Background(), key, []byte("old")))
	failStep(t, "sync")
	seamError(t, s.Store(context.Background(), key, []byte("new")), "store", key)
	if b, err := os.ReadFile(filepath.Join(dir, "acme/cache", key)); err != nil || string(b) != "old" {
		t.Errorf("the key holds %q, %v; want old", b, err)
	}
	if names, err := os.ReadDir(filepath.Join(dir, "acme/cache/kd/ca")); err != nil || len(names) != 1 {
		t.Errorf("key directory has the names %v, %v; want only key", names, err)
	}
}

func TestTS16FailedDirectorySyncFailsStore(t *testing.T) {
	s, _ := newStore(t)
	const key = "kd/ca/key"
	failStep(t, "dirsync")
	seamError(t, s.Store(context.Background(), key, []byte("new")), "store", key)
}

// A failed directory sync fails Delete, with a fixed rule and no path. The
// key is gone: the removal comes before the sync.
func TestTS16FailedDirectorySyncFailsDelete(t *testing.T) {
	s, dir := newStore(t)
	const key = "kd/ca/key"
	mustNil(t, s.Store(context.Background(), key, []byte("v")))
	failStep(t, "dirsync")
	seamError(t, s.Delete(context.Background(), key), "delete", key)
	if _, err := os.Lstat(filepath.Join(dir, "acme/cache", key)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Lstat of the key = %v, want not exist", err)
	}
}

// Delete syncs the directory of the key. Then it syncs each directory above
// it, up to the cache directory. Each one is synced one time, in this order.
func TestTS16DeleteSyncsTheDirectoryOfTheKeyAndEachDirectoryAboveIt(t *testing.T) {
	s, _ := newStore(t)
	const key = "kd/ca/key"
	mustNil(t, s.Store(context.Background(), key, []byte("v")))
	var steps []string
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		steps = append(steps, step+" "+name)
		return nil
	}})
	mustNil(t, s.Delete(context.Background(), key))
	if want := []string{"dirsync kd/ca", "dirsync kd", "dirsync ."}; !slices.Equal(steps, want) {
		t.Errorf("steps = %q, want %q", steps, want)
	}
}

// storeAndOther stores the value old at key and makes the cache directory
// "other", a directory that a link can name.
func storeAndOther(t *testing.T, s *Store, dir, key string) (cache string) {
	t.Helper()
	cache = filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(context.Background(), key, []byte("old")))
	mustNil(t, os.Mkdir(filepath.Join(cache, "other"), 0o700))
	return cache
}

// atFirstDirsync runs act at the first directory sync, after the sync opened
// its directory.
func atFirstDirsync(t *testing.T, act func()) {
	t.Helper()
	done := false
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if step == "dirsync" && !done {
			done = true
			act()
		}
		return nil
	}})
}

// linkKd moves the directory kd of the cache to kd-real and makes kd a link to
// the cache directory "other".
func linkKd(t *testing.T, cache string) {
	t.Helper()
	mustNil(t, os.Rename(filepath.Join(cache, "kd"), filepath.Join(cache, "kd-real")))
	mustNil(t, os.Symlink("other", filepath.Join(cache, "kd")))
}

// wantText fails unless the text of err is exactly want. The text has no path.
func wantText(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != "listener: cert cache: "+want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// A directory above the key directory becomes a link between the first and the
// second directory sync. Store gives the link rule and writes nothing there.
func TestTS16StoreGivesTheLinkRuleWhenADirectoryBecomesALinkAtTheDirectorySync(t *testing.T) {
	s, dir := newStore(t)
	cache := storeAndOther(t, s, dir, "kd/ca/key")
	atFirstDirsync(t, func() { linkKd(t, cache) })
	wantText(t, s.Store(context.Background(), "kd/ca/key", []byte("new")), "store: "+ruleLink)
	if names, err := os.ReadDir(filepath.Join(cache, "other")); err != nil || len(names) != 0 {
		t.Errorf("the link target has the names %v, %v; want none", names, err)
	}
}

// The same swap, before the write opens the key directory. The write is
// refused with the link rule, and the old value stays.
func TestTS16StoreGivesTheLinkRuleAndKeepsTheOldValueWhenTheKeyDirectoryBecomesALinkBeforeTheWrite(t *testing.T) {
	s, dir := newStore(t)
	cache := storeAndOther(t, s, dir, "kd/key")
	done := false
	// The check of the write is the first check of the name kd by name.
	safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(name string) {
		if !done && name == "kd" {
			done = true
			linkKd(t, cache)
		}
	}})
	wantText(t, s.Store(context.Background(), "kd/key", []byte("new")), "store: "+ruleLink)
	if !done {
		t.Error("the swap did not run")
	}
	if names, err := os.ReadDir(filepath.Join(cache, "other")); err != nil || len(names) != 0 {
		t.Errorf("the link target has the names %v, %v; want none", names, err)
	}
	if b, err := os.ReadFile(filepath.Join(cache, "kd-real/key")); err != nil || string(b) != "old" {
		t.Errorf("the key holds %q, %v; want old", b, err)
	}
}

// A directory above the key directory gets group and other bits between the
// first and the second directory sync. Store gives the mode rule.
func TestTS16StoreGivesTheModeRuleWhenADirectoryGetsGroupBitsAtTheDirectorySync(t *testing.T) {
	s, dir := newStore(t)
	cache := storeAndOther(t, s, dir, "kd/ca/key")
	atFirstDirsync(t, func() { mustNil(t, os.Chmod(filepath.Join(cache, "kd"), 0o755)) })
	wantText(t, s.Store(context.Background(), "kd/ca/key", []byte("new")), "store: "+ruleMode)
}

// The key directory gets group and other bits after the directory checks of
// Store and before the write opens it. The write is refused, the old value
// stays.
func TestTS16StoreRefusesAKeyDirectoryThatGetsGroupBitsBeforeTheWrite(t *testing.T) {
	s, dir := newStore(t)
	cache := storeAndOther(t, s, dir, "kd/key")
	done := false
	safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(name string) {
		if !done && name == "kd" {
			done = true
			mustNil(t, os.Chmod(filepath.Join(cache, "kd"), 0o755))
		}
	}})
	wantText(t, s.Store(context.Background(), "kd/key", []byte("new")), "store: "+ruleMode)
	if !done {
		t.Error("the mode change did not run")
	}
	if b, err := os.ReadFile(filepath.Join(cache, "kd/key")); err != nil || string(b) != "old" {
		t.Errorf("the key holds %q, %v; want old", b, err)
	}
}

// A directory above the key directory becomes a link between the first and
// the second directory sync of Delete. Delete gives the link rule.
func TestTS16DeleteGivesTheLinkRuleWhenADirectoryBecomesALinkAtTheDirectorySync(t *testing.T) {
	s, dir := newStore(t)
	cache := storeAndOther(t, s, dir, "kd/ca/key")
	atFirstDirsync(t, func() { linkKd(t, cache) })
	wantText(t, s.Delete(context.Background(), "kd/ca/key"), "delete: "+ruleLink)
}

// syncRefusals change the directory kd at the first directory sync of a key
// below kd. The next sync, of kd, is then refused for the reason of the rule.
var syncRefusals = []struct {
	name, rule string
	act        func(t *testing.T, cache string)
	owner      bool // the owner check refuses kd
	changed    bool // another directory takes the place of kd after its check
}{
	{name: "other owner", rule: ruleOwner, owner: true},
	{name: "file in place of the directory", rule: ruleNotDir, act: fileInPlaceOfKd},
	{name: "other directory after the check", rule: ruleLink, changed: true},
	{name: "setgid bit", rule: ruleSpecial, act: func(t *testing.T, cache string) {
		mustNil(t, os.Chmod(filepath.Join(cache, "kd"), 0o700|fs.ModeSetgid))
	}},
	{name: "sticky bit", rule: ruleSpecial, act: func(t *testing.T, cache string) {
		mustNil(t, os.Chmod(filepath.Join(cache, "kd"), 0o700|fs.ModeSticky))
	}},
}

// fileInPlaceOfKd moves the directory kd of the cache to kd-real and makes kd a
// regular file.
func fileInPlaceOfKd(t *testing.T, cache string) {
	t.Helper()
	mustNil(t, os.Rename(filepath.Join(cache, "kd"), filepath.Join(cache, "kd-real")))
	mustNil(t, os.WriteFile(filepath.Join(cache, "kd"), nil, 0o600))
}

// otherDirInPlaceOfKd moves the directory kd of the cache to kd-real and puts
// the directory "other" in its place.
func otherDirInPlaceOfKd(t *testing.T, cache string) {
	t.Helper()
	mustNil(t, os.Rename(filepath.Join(cache, "kd"), filepath.Join(cache, "kd-real")))
	mustNil(t, os.Rename(filepath.Join(cache, "other"), filepath.Join(cache, "kd")))
}

// Each refusal of the sync of a directory gives the text of its own rule, in
// Store and in Delete, with no path in the text.
func TestTS16StoreAndDeleteGiveTheRuleOfTheRefusalAtTheDirectorySync(t *testing.T) {
	for _, tc := range syncRefusals {
		for _, op := range []string{"store", "delete"} {
			t.Run(tc.name+"/"+op, func(t *testing.T) {
				s, dir := newStore(t)
				cache := storeAndOther(t, s, dir, "kd/ca/key")
				fi, err := os.Lstat(filepath.Join(cache, "kd"))
				mustNil(t, err)
				kd, _ := safefile.Identity(fi)
				var armed, owner, changed bool
				safefiletest.Set(t, safefiletest.Hooks{
					Step: func(step, _ string) error {
						if step == "dirsync" && !armed {
							armed, owner, changed = true, tc.owner, tc.changed
							if tc.act != nil {
								tc.act(t, cache)
							}
						}
						return nil
					},
					OtherOwner: func(id safefile.FileID) bool { return owner && id == kd },
					AfterCheck: func(name string) {
						if changed && name == "kd" {
							changed = false
							otherDirInPlaceOfKd(t, cache)
						}
					},
				})
				if op == "store" {
					err = s.Store(context.Background(), "kd/ca/key", []byte("new"))
				} else {
					err = s.Delete(context.Background(), "kd/ca/key")
				}
				if !armed {
					t.Error("no directory sync ran")
				}
				wantText(t, err, op+": "+tc.rule)
			})
		}
	}
}

// The key directory is gone at the first directory sync. Store gives the rule
// for a file that cannot be accessed, and the error does not match not exist.
// Delete gives "key is missing", and the error matches not exist.
func TestTS16StoreAndDeleteGiveTheirOwnRuleWhenTheKeyDirectoryIsGoneAtTheDirectorySync(t *testing.T) {
	for _, op := range []string{"store", "delete"} {
		t.Run(op, func(t *testing.T) {
			s, dir := newStore(t)
			cache := storeAndOther(t, s, dir, "kd/ca/key")
			atFirstDirsync(t, func() { mustNil(t, os.RemoveAll(filepath.Join(cache, "kd"))) })
			if op == "store" {
				err := s.Store(context.Background(), "kd/ca/key", []byte("new"))
				wantText(t, err, "store: "+ruleIO)
				if errors.Is(err, fs.ErrNotExist) {
					t.Error("the Store error matches not exist")
				}
				return
			}
			err := s.Delete(context.Background(), "kd/ca/key")
			wantText(t, err, "delete: "+ruleMissing)
			if !errors.Is(err, fs.ErrNotExist) {
				t.Error("the Delete error does not match not exist")
			}
		})
	}
}

// The key directory becomes a file, or another directory, when the write opens
// it. The write gives the rule of the refusal, and the old value stays.
func TestTS16StoreGivesTheRuleOfTheRefusalAtTheWrite(t *testing.T) {
	cases := []struct {
		name, rule string
		afterCheck bool // swap between the check and the open, not before the check
		swap       func(t *testing.T, cache string)
	}{
		{"file in place of the directory", ruleNotDir, false, fileInPlaceOfKd},
		{"other directory after the check", ruleLink, true, otherDirInPlaceOfKd},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, dir := newStore(t)
			cache := storeAndOther(t, s, dir, "kd/key")
			done := false
			swap := func(name string) {
				if !done && name == "kd" {
					done = true
					tc.swap(t, cache)
				}
			}
			h := safefiletest.Hooks{BeforeCheck: swap}
			if tc.afterCheck {
				h = safefiletest.Hooks{AfterCheck: swap}
			}
			safefiletest.Set(t, h)
			wantText(t, s.Store(context.Background(), "kd/key", []byte("new")), "store: "+tc.rule)
			if !done {
				t.Error("the swap did not run")
			}
			if b, err := os.ReadFile(filepath.Join(cache, "kd-real/key")); err != nil || string(b) != "old" {
				t.Errorf("the key holds %q, %v; want old", b, err)
			}
		})
	}
}

// storeSteps lists the steps of one Store of key with value, in order.
func storeSteps(t *testing.T, s *Store, key string) []string {
	t.Helper()
	var steps []string
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		steps = append(steps, step)
		return nil
	}})
	mustNil(t, s.Store(context.Background(), key, []byte("new")))
	return steps
}

// A crash stops Store at each step, with no later step and no cleanup. Load
// then gives the old value or the new value, never a part. A new Open removes
// the leftover temporary file, and a Store of the key passes.
func TestTS38CacheStoreCrashLeavesTheOldValueOrTheNewValue(t *testing.T) {
	ctx := context.Background()
	const key = "kd/ca/key"
	probe, _ := newStore(t)
	// The steps of the Store are the same for each run of it.
	var steps []string
	t.Run("steps", func(t *testing.T) { steps = storeSteps(t, probe, key) })
	if len(steps) != 8 {
		t.Fatalf("the Store ran %d steps, want 8: %q", len(steps), steps)
	}
	oldValue := bytes.Repeat([]byte("o"), 3000)
	newValue := bytes.Repeat([]byte("nm"), 3000)
	for _, hasOld := range []bool{true, false} {
		for i := range steps {
			t.Run(fmt.Sprintf("old=%v/crash at step %d %s", hasOld, i, steps[i]), func(t *testing.T) {
				s, dir := newStore(t)
				if hasOld {
					mustNil(t, s.Store(ctx, key, oldValue))
				}
				n := 0
				safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
					if n++; n == i+1 {
						return safefiletest.Crash
					}
					return nil
				}})
				if err := s.Store(ctx, key, newValue); err == nil {
					t.Fatal("Store gave no error after the crash")
				}
				if n != i+1 {
					t.Fatalf("the hook ran %d times, want %d: a step ran after the crash", n, i+1)
				}
				got, err := s.Load(ctx, key)
				switch {
				case err == nil && (bytes.Equal(got, newValue) || hasOld && bytes.Equal(got, oldValue)):
				case err != nil && !hasOld && errors.Is(err, fs.ErrNotExist):
				default:
					t.Errorf("Load = %d bytes, %v; want the old value, the new value or a missing key", len(got), err)
				}
				// A new Open of the same cache removes the leftover file.
				state, err := os.OpenRoot(dir)
				mustNil(t, err)
				defer state.Close()
				s2, err := Open(state, "acme/cache")
				mustNil(t, err)
				defer s2.Close()
				if c := countTmp(t, filepath.Join(dir, "acme/cache")); c != 0 {
					t.Errorf("%d temporary names stay after Open", c)
				}
				// Only the key stays, so Open sweeps the prefix of the write.
				names, err := os.ReadDir(filepath.Join(dir, "acme/cache/kd/ca"))
				mustNil(t, err)
				for _, n := range names {
					if n.Name() != "key" {
						t.Errorf("name %q stays in the key directory after Open", n.Name())
					}
				}
				mustNil(t, s2.Store(ctx, key, newValue))
				if got, err := s2.Load(ctx, key); err != nil || !bytes.Equal(got, newValue) {
					t.Errorf("Load after the new Store = %d bytes, %v", len(got), err)
				}
			})
		}
	}
}

// The files of the cache have mode 0600 also under umask 0377. The temporary
// file has mode 0600 when it gets its value, and the key file keeps it.
func TestTS16FilesAreMode0600UnderUmask0377(t *testing.T) {
	s, dir := newStore(t)
	cache := filepath.Join(dir, "acme/cache")
	old := syscall.Umask(0o377)
	t.Cleanup(func() { syscall.Umask(old) })
	checked := 0
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if step == "sync" {
			fi, err := os.Lstat(filepath.Join(cache, name))
			if err != nil || fi.Mode() != 0o600 {
				t.Errorf("temporary file: %v, %v; want mode 0600", fi, err)
			}
			checked++
		}
		return nil
	}})
	// A key with one part makes no directory, which umask 0377 would block.
	mustNil(t, s.Store(context.Background(), "key", []byte("k")))
	if fi, err := os.Lstat(filepath.Join(cache, "key")); err != nil || fi.Mode() != 0o600 {
		t.Errorf("key file: %v, %v; want mode 0600", fi, err)
	}
	if checked != 1 {
		t.Errorf("the sync step ran %d times, want 1", checked)
	}
}

func TestTS16StoreOverAHardLinkKeepsTheOutsideFile(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	mustNil(t, os.Link(target, filepath.Join(dir, "acme/cache/hl")))
	mustNil(t, s.Store(ctx, "hl", []byte("new")))
	unchanged(t, target)
	if b, err := s.Load(ctx, "hl"); err != nil || string(b) != "new" {
		t.Fatalf("Load = %q, %v", b, err)
	}
}

// outside makes a directory next to the state directory, with a file that has
// the marker bytes and mode 0640.
func outside(t *testing.T, dir string) (target string) {
	t.Helper()
	out := filepath.Join(filepath.Dir(dir), "outside-"+filepath.Base(dir))
	mustNil(t, os.MkdirAll(out, 0o700))
	target = filepath.Join(out, "file")
	mustNil(t, os.WriteFile(target, []byte(marker), 0o640))
	mustNil(t, os.Chmod(target, 0o640))
	return target
}

// unchanged fails if the outside file differs from the bytes and mode that
// outside gave it, or if the outside directory has another file.
func unchanged(t *testing.T, target string) {
	t.Helper()
	b, err := os.ReadFile(target)
	fi, serr := os.Stat(target)
	if err != nil || serr != nil || string(b) != marker || fi.Mode().Perm() != 0o640 {
		t.Errorf("outside file changed: %q %v %v", b, fi, err)
	}
	if names, _ := os.ReadDir(filepath.Dir(target)); len(names) != 1 {
		t.Errorf("outside directory has %d names, want 1", len(names))
	}
}

// noMarker fails if the text of err holds the marker bytes or the key.
func noMarker(t *testing.T, err error, key string) {
	t.Helper()
	if err == nil {
		t.Error("no error")
	} else if s := err.Error(); strings.Contains(s, "PRIVATE KEY") || (key != "" && strings.Contains(s, key)) ||
		!strings.HasPrefix(s, "listener: cert cache: ") {
		t.Errorf("error text %q", s)
	}
}

func TestTS16SymlinkInPlaceOfFileOrKeyDirectoryIsRefused(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, os.MkdirAll(filepath.Join(cache, "kd"), 0o700))
	mustNil(t, os.Symlink(target, filepath.Join(cache, "linkfile")))
	mustNil(t, os.Symlink(filepath.Dir(target), filepath.Join(cache, "linkdir")))
	for _, key := range []string{"linkfile", "linkdir", "linkdir/file", "linkdir/new"} {
		_, err := s.Load(ctx, key)
		noMarker(t, err, key)
		_, err = s.Stat(ctx, key)
		noMarker(t, err, key)
		noMarker(t, s.Store(ctx, key, []byte("changed")), key)
		noMarker(t, s.Delete(ctx, key), key)
		if s.Exists(ctx, key) {
			t.Errorf("Exists(%q) is true", key)
		}
		unchanged(t, target)
	}
	if _, err := s.List(ctx, "linkdir", true); err == nil {
		t.Error("List through a link = nil")
	}
	// A link in a listing is an error, not a key.
	if _, err := s.List(ctx, "", false); err == nil {
		t.Error("List with a link in it = nil")
	}
	unchanged(t, target)
}

func TestTS16SymlinkInPlaceOfCacheDirectoryIsRefused(t *testing.T) {
	_, dir := newStore(t)
	target := outside(t, dir)
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	for _, in := range []string{"acme/cache", "acme"} { // the cache directory, and its parent
		mustNil(t, os.RemoveAll(filepath.Join(dir, "acme")))
		mustNil(t, os.MkdirAll(filepath.Join(dir, "acme/real"), 0o700))
		mustNil(t, os.Symlink("real", filepath.Join(dir, "acme/cache")))
		if in == "acme" {
			mustNil(t, os.RemoveAll(filepath.Join(dir, "acme")))
			mustNil(t, os.Symlink(filepath.Dir(target), filepath.Join(dir, "acme")))
		}
		s, err := Open(state, "acme/cache")
		if err == nil {
			s.Close()
		}
		noMarker(t, err, "")
		unchanged(t, target)
	}
}

func TestTS16DirectoryModeAndOwnerAreChecked(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	target := outside(t, dir)
	mustNil(t, s.Store(ctx, "kd/key", []byte("v")))
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	for _, p := range []string{cache, filepath.Join(cache, "kd")} {
		for _, mode := range []fs.FileMode{0o755, 0o710, 0o701} {
			mustNil(t, os.Chmod(p, mode))
			_, err := s.Load(ctx, "kd/key")
			noMarker(t, err, "kd/key")
			noMarker(t, s.Store(ctx, "kd/key2", nil), "kd/key2")
			noMarker(t, s.Store(ctx, "kd/sub/key", nil), "kd/sub/key")
			if _, err := os.Lstat(filepath.Join(cache, "kd/sub")); err == nil {
				t.Error("Store made a directory inside a refused directory")
			}
			mustNil(t, os.Chmod(p, 0o700))
		}
	}
	// Open checks the cache directory and each directory above it in the state.
	for _, p := range []string{cache, filepath.Join(dir, "acme")} {
		mustNil(t, os.Chmod(p, 0o755))
		o, err := Open(state, "acme/cache")
		if err == nil {
			o.Close()
			t.Errorf("Open accepted mode 755 on %s", p)
		}
		mustNil(t, os.Chmod(p, 0o700))
	}
	if _, err := s.Load(ctx, "kd/key"); err != nil {
		t.Fatalf("Load after the repair = %v", err)
	}
	// The hook gives another owner to one directory. The cache directory has the
	// other owner: Load and Open refuse it.
	setOtherOwner(t, cache)
	_, err = s.Load(ctx, "kd/key")
	wantError(t, err, "load", ruleOwner)
	noMarker(t, err, "kd/key")
	o, err := Open(state, "acme/cache")
	if err == nil {
		o.Close()
	}
	wantError(t, err, "open", ruleOwner)
	// The parent of the cache directory has the other owner: Open refuses it, and
	// Load does not check it.
	setOtherOwner(t, filepath.Join(dir, "acme"))
	o, err = Open(state, "acme/cache")
	if err == nil {
		o.Close()
	}
	wantError(t, err, "open", ruleOwner)
	if _, err := s.Load(ctx, "kd/key"); err != nil {
		t.Errorf("Load with another owner on the parent = %v", err)
	}
	// The key directory has the other owner: Load refuses it.
	setOtherOwner(t, filepath.Join(cache, "kd"))
	_, err = s.Load(ctx, "kd/key")
	wantError(t, err, "load", ruleOwner)
	unchanged(t, target)
}

// setOtherOwner makes the hook give another owner to the file or directory at
// the host path p, and to no other inode. The hook stays until the test ends or
// the next call. A later call changes the inode, as one hook set is active.
func setOtherOwner(t *testing.T, p string) {
	t.Helper()
	fi, err := os.Lstat(p)
	mustNil(t, err)
	id, ok := safefile.Identity(fi)
	if !ok {
		t.Fatalf("no file identity for %s", p)
	}
	if otherOwnerID.Swap(&id) == nil {
		safefiletest.Set(t, safefiletest.Hooks{OtherOwner: func(f safefile.FileID) bool {
			o := otherOwnerID.Load()
			return o != nil && *o == f
		}})
		t.Cleanup(func() { otherOwnerID.Store(nil) })
	}
}

// otherOwnerID is the file that setOtherOwner gives another owner.
var otherOwnerID atomic.Pointer[safefile.FileID]

// A check is not enough if the directory changes after it. These tests change
// the directory between two calls and between Open and the first call.
func TestTS16LinkMadeAfterOpenOrBetweenCallsIsRefused(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(ctx, "kd/key", []byte("v")))
	if _, err := s.Load(ctx, "kd/key"); err != nil {
		t.Fatal(err)
	}
	// The key directory becomes a link between two calls.
	mustNil(t, os.Rename(filepath.Join(cache, "kd"), filepath.Join(cache, "kd-moved")))
	mustNil(t, os.Symlink(filepath.Dir(target), filepath.Join(cache, "kd")))
	_, err := s.Load(ctx, "kd/file")
	noMarker(t, err, "kd/file")
	noMarker(t, s.Store(ctx, "kd/file", []byte("changed")), "kd/file")
	noMarker(t, s.Delete(ctx, "kd/file"), "kd/file")
	unchanged(t, target)
	// The key file becomes a link after Open.
	mustNil(t, os.Remove(filepath.Join(cache, "kd")))
	mustNil(t, os.Rename(filepath.Join(cache, "kd-moved"), filepath.Join(cache, "kd")))
	mustNil(t, os.Remove(filepath.Join(cache, "kd/key")))
	mustNil(t, os.Symlink(target, filepath.Join(cache, "kd/key")))
	_, err = s.Load(ctx, "kd/key")
	noMarker(t, err, "kd/key")
	noMarker(t, s.Store(ctx, "kd/key", []byte("changed")), "kd/key")
	unchanged(t, target)
	// A link replaces the cache directory after Open. The open root still holds
	// the old directory, so nothing outside the root changes.
	mustNil(t, os.Rename(cache, cache+"-moved"))
	mustNil(t, os.Symlink(filepath.Dir(target), cache))
	if err := s.Store(ctx, "new", []byte("changed")); err != nil {
		t.Errorf("Store after the replacement of the cache directory = %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(cache+"-moved", "new")); err != nil || string(b) != "changed" {
		t.Errorf("the old cache directory holds %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(target), "new")); err == nil {
		t.Error("Store made a file in the directory that the link names")
	}
	unchanged(t, target)
}

func TestTS16OpenRefusesADirectorySwappedForALinkAfterTheCheck(t *testing.T) {
	_, dir := newStore(t)
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	// other is a real directory in the state directory that the link will name.
	other := filepath.Join(dir, "acme/other")
	mustNil(t, os.Mkdir(other, 0o700))
	cache := filepath.Join(dir, "acme/cache")
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(part string) {
		if part != "cache" {
			return
		}
		mustNil(t, os.Rename(cache, cache+"-real"))
		mustNil(t, os.Symlink("other", cache))
	}})
	s, err := Open(state, "acme/cache")
	if err == nil {
		// If Open accepted the link, this Store would reach the other directory.
		s.Store(context.Background(), "key", []byte("v"))
		s.Close()
	}
	wantError(t, err, "open", ruleLink)
	if names, err := os.ReadDir(other); err != nil || len(names) != 0 {
		t.Errorf("the other directory has %d names, %v; want none", len(names), err)
	}
}

func TestTS16OpenRefusesAParentSwappedForALinkAfterTheCheck(t *testing.T) {
	_, dir := newStore(t)
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	// other is a real directory in the state directory. It has a cache directory
	// that passes every check, so only the link shows the swap.
	other := filepath.Join(dir, "other")
	mustNil(t, os.MkdirAll(filepath.Join(other, "cache"), 0o700))
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(part string) {
		if part != "acme" {
			return
		}
		mustNil(t, os.Rename(filepath.Join(dir, "acme"), filepath.Join(dir, "acme-real")))
		mustNil(t, os.Symlink("other", filepath.Join(dir, "acme")))
	}})
	s, err := Open(state, "acme/cache")
	if err == nil {
		// If Open accepted the link, this Store would reach the other directory.
		s.Store(context.Background(), "key", []byte("v"))
		s.Close()
	}
	wantError(t, err, "open", ruleLink)
	if names, err := os.ReadDir(filepath.Join(other, "cache")); err != nil || len(names) != 0 {
		t.Errorf("the cache directory of the other directory has %d names, %v; want none", len(names), err)
	}
}

func TestTS16OpenUsesTheDirectoryThatItOpenedForEarlierPartsWhenAParentChanges(t *testing.T) {
	dir := t.TempDir()
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	mustNil(t, os.MkdirAll(filepath.Join(dir, "acme/cache"), 0o700))
	// other is a real directory with a cache directory that passes every check.
	// The hook swaps acme for a link to it before the check of cache.
	other := filepath.Join(dir, "other")
	mustNil(t, os.MkdirAll(filepath.Join(other, "cache"), 0o700))
	safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(part string) {
		if part != "cache" {
			return
		}
		mustNil(t, os.Rename(filepath.Join(dir, "acme"), filepath.Join(dir, "acme-real")))
		mustNil(t, os.Symlink("other", filepath.Join(dir, "acme")))
	}})
	s, err := Open(state, "acme/cache")
	mustNil(t, err)
	defer s.Close()
	mustNil(t, s.Store(context.Background(), "key", []byte("v")))
	if b, err := os.ReadFile(filepath.Join(dir, "acme-real/cache/key")); err != nil || string(b) != "v" {
		t.Errorf("the cache directory below the real acme holds %q, %v; want v", b, err)
	}
	if names, err := os.ReadDir(filepath.Join(other, "cache")); err != nil || len(names) != 0 {
		t.Errorf("the other cache directory has %d names, %v; want none", len(names), err)
	}
}

// The hook puts a new directory in place of the cache directory before the
// check. Open checks the new one. At a later position, Open refuses it.
func TestTS16OpenChecksTheDirectoryThatIsThereAtTheCheck(t *testing.T) {
	dir := t.TempDir()
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, os.MkdirAll(cache, 0o700))
	safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(part string) {
		if part == "cache" {
			mustNil(t, os.Rename(cache, cache+"-old"))
			mustNil(t, os.Mkdir(cache, 0o700))
		}
	}})
	s, err := Open(state, "acme/cache")
	mustNil(t, err)
	defer s.Close()
	mustNil(t, s.Store(context.Background(), "key", []byte("v")))
	if _, err := os.Lstat(filepath.Join(cache, "key")); err != nil {
		t.Errorf("the new cache directory has no key file: %v", err)
	}
}

func TestTS16OpenCallsFsyncOnlyOnDirectoriesThatTheWalkOpened(t *testing.T) {
	dir := t.TempDir()
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	// other is a real directory with a cache directory. The first fsync swaps
	// acme for a link to it.
	other := filepath.Join(dir, "other")
	mustNil(t, os.MkdirAll(filepath.Join(other, "cache"), 0o700))
	id := func(p string) safefile.FileID {
		fi, err := os.Stat(filepath.Join(dir, p))
		mustNil(t, err)
		id, ok := safefile.Identity(fi)
		if !ok {
			t.Fatalf("no file identity for %s", p)
		}
		return id
	}
	// The directory of a sync is the last one that the owner check saw. The
	// state directory has no owner check, so its sync has the zero identity.
	var last safefile.FileID
	var got, wantIDs []safefile.FileID
	var steps []string
	swapped := false
	// A sync that opened a directory by a path from the state root would find
	// the link and fail. A sync of the opened root does not.
	safefiletest.Set(t, safefiletest.Hooks{
		OtherOwner: func(id safefile.FileID) bool { last = id; return false },
		Step: func(step, name string) error {
			if step != "dirsync" {
				return nil
			}
			if !swapped {
				swapped = true
				wantIDs = []safefile.FileID{id("acme/cache"), id("acme"), {}}
				mustNil(t, os.Rename(filepath.Join(dir, "acme"), filepath.Join(dir, "acme-real")))
				mustNil(t, os.Symlink("other", filepath.Join(dir, "acme")))
			}
			steps, got = append(steps, name), append(got, last)
			last = safefile.FileID{}
			return nil
		}})
	s, err := Open(state, "acme/cache")
	if err == nil {
		s.Close()
	}
	mustNil(t, err)
	if want := []string{".", ".", "."}; !slices.Equal(steps, want) {
		t.Errorf("fsync of %q, want %q", steps, want)
	}
	// The order is the cache directory, its parent, then the state directory.
	if !slices.Equal(got, wantIDs) {
		t.Errorf("the syncs opened the directories %v, want %v", got, wantIDs)
	}
	if st, err := os.Lstat(filepath.Join(dir, "acme")); err != nil || st.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("the swap did not run: %v, %v", st, err)
	}
}

// The sweep removes a leftover file in kd. Then kd becomes a link before the
// sweep sync. The sync still runs on the open directory, with the step "sync".
// A sync that opens kd by its path would find the link and run no such step.
func TestTS16OpenSyncsTheDirectoryWhereItRemovedATemporaryFileAfterASwap(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, os.MkdirAll(filepath.Join(cache, "kd"), 0o700))
	mustNil(t, os.Mkdir(filepath.Join(cache, "other"), 0o700))
	mustNil(t, os.WriteFile(filepath.Join(cache, "kd", tmpPrefix+"x"), nil, 0o600))
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	swapped := false
	swap := func() {
		if _, err := os.Lstat(filepath.Join(cache, "kd", tmpPrefix+"x")); !swapped &&
			errors.Is(err, fs.ErrNotExist) {
			swapped = true
			linkKd(t, cache)
		}
	}
	var syncs []string
	safefiletest.Set(t, safefiletest.Hooks{
		BeforeCheck: func(name string) {
			if name == "kd" {
				swap()
			}
		},
		Step: func(step, name string) error {
			if step == "sync" && name == "kd" {
				swap()
			}
			if step == "sync" || step == "dirsync" {
				syncs = append(syncs, step+" "+name)
			}
			return nil
		}})
	s, err := Open(state, "acme/cache")
	mustNil(t, err)
	s.Close()
	if !swapped {
		t.Error("the swap did not run")
	}
	if want := []string{"sync kd", "dirsync .", "dirsync .", "dirsync ."}; !slices.Equal(syncs, want) {
		t.Errorf("syncs = %q, want %q", syncs, want)
	}
}

// The state directory belongs to the caller. Open does not check its mode.
func TestTS16OpenAcceptsAStateDirectoryWithGroupAndOtherBits(t *testing.T) {
	dir := t.TempDir()
	mustNil(t, os.Chmod(dir, 0o755))
	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	s, err := Open(state, "acme/cache")
	mustNil(t, err)
	s.Close()
}

func TestTS16LoadDoesNotReturnTheBytesOfAnotherKeyWhenALinkReplacesTheKeyFile(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(ctx, "key", []byte("own value")))
	mustNil(t, s.Store(ctx, "other-key", []byte("value of another key")))
	calls := 0
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(string) {
		if calls++; calls == 1 {
			mustNil(t, os.Remove(filepath.Join(cache, "key")))
			mustNil(t, os.Symlink("other-key", filepath.Join(cache, "key")))
		}
	}})
	b, err := s.Load(ctx, "key")
	if calls < 1 {
		t.Errorf("the hook ran %d times, want 1 or more", calls)
	}
	// The link stays at the key, so the second try gives the link rule.
	wantError(t, err, "load", ruleLink)
	if b != nil {
		t.Errorf("Load returned %d bytes with an error", len(b))
	}
}

func TestTS16LoadGivesTheChangedRuleWhenEveryTryFindsAnotherFile(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(ctx, "key", []byte("v")))
	calls := 0
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(string) {
		// A new file with its own inode replaces the key file at each try.
		if calls++; calls > loadTries {
			t.Fatalf("Load made try %d, want at most %d", calls, loadTries)
		}
		tmp := filepath.Join(cache, ".tmp-replace")
		mustNil(t, os.WriteFile(tmp, []byte("v"), 0o600))
		mustNil(t, os.Rename(tmp, filepath.Join(cache, "key")))
	}})
	b, err := s.Load(ctx, "key")
	wantError(t, err, "load", ruleChanged)
	if b != nil {
		t.Errorf("Load returned %d bytes with an error", len(b))
	}
	if calls != loadTries {
		t.Errorf("Load made %d tries, want %d", calls, loadTries)
	}
}

func TestTS16LoadReadsAtMost64KiBPlusOneByteOfAFileThatGrowsBeforeTheRead(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	mustNil(t, s.Store(ctx, "key", []byte("v")))
	// The file grows after the size checks of the open file and before the read.
	// The size checks have passed, so only the read limit bounds the memory. The
	// file is sparse, so the growth costs no disk.
	s.hooks.betweenSizeCheckAndRead = func() {
		mustNil(t, os.Truncate(filepath.Join(dir, "acme/cache/key"), 32<<20))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b, err := s.Load(ctx, "key")
	runtime.ReadMemStats(&after)
	wantError(t, err, "load", ruleSize)
	if b != nil {
		t.Errorf("Load returned %d bytes with an error", len(b))
	}
	// A read of the whole file allocates 32 MiB or more. The limit is 64 KiB +
	// 1 byte. A Load with this limit allocates 144 to 154 KiB, and 286 to 296
	// KiB with the race detector. A Load with a limit of twice the cap
	// allocates 304 KiB, and 606 KiB with the race detector. The constant
	// readAllocMax is between these two numbers for each mode.
	n := after.TotalAlloc - before.TotalAlloc
	t.Logf("Load allocated %d bytes", n)
	if n > readAllocMax {
		t.Errorf("Load allocated %d bytes for a file that grew to 32 MiB", n)
	}
}

func TestTS16LoadRefusesAKeyFileWithTwoLinksAtTheLstatBeforeTheOpen(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(ctx, "key", []byte("v")))
	mustNil(t, os.Link(filepath.Join(cache, "key"), filepath.Join(cache, "second-name")))
	// If Load went on to the open, the hook would remove the second name, and the
	// open file would have one link.
	calls := 0
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(string) {
		calls++
		mustNil(t, os.Remove(filepath.Join(cache, "second-name")))
	}})
	b, err := s.Load(ctx, "key")
	// Load refuses at the Lstat, so it stops before the point where it calls the
	// hook.
	if calls != 0 {
		t.Errorf("the hook ran %d times, want 0: Load went on after the Lstat", calls)
	}
	wantError(t, err, "load", ruleLinks)
	if b != nil {
		t.Errorf("Load returned %d bytes with an error", len(b))
	}
}

func TestTS16LoadRefusesAKeyFileThatGetsASecondLinkAfterTheLstat(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(ctx, "key", []byte("v")))
	// The key file has one link at the Lstat. The hook makes a second name for the
	// same file, so the open file has two links.
	calls := 0
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(string) {
		calls++
		mustNil(t, os.Link(filepath.Join(cache, "key"), filepath.Join(cache, "second-name")))
	}})
	b, err := s.Load(ctx, "key")
	if calls != 1 {
		t.Errorf("the hook ran %d times, want 1", calls)
	}
	wantError(t, err, "load", ruleLinks)
	if b != nil {
		t.Errorf("Load returned %d bytes with an error", len(b))
	}
}

// The hook adds a second name for the open key file after the open and before
// Stat. Stat of the open file then shows two links. If Load called the hook
// after Stat, it would not see the link and would return the value.
func TestTS16LoadRefusesAKeyFileThatGetsASecondLinkAfterTheOpen(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(ctx, "key", []byte("v")))
	calls := 0
	safefiletest.Set(t, safefiletest.Hooks{AfterOpen: func(string) {
		calls++
		mustNil(t, os.Link(filepath.Join(cache, "key"), filepath.Join(cache, "second-name")))
	}})
	b, err := s.Load(ctx, "key")
	if calls != 1 {
		t.Errorf("the hook ran %d times, want 1", calls)
	}
	wantError(t, err, "load", ruleLinks)
	if b != nil {
		t.Errorf("Load returned %d bytes with an error", len(b))
	}
}

// A hook does the rename of a Store at three fixed points of a Load. So the
// test does not depend on the order of two goroutines. At each point Load
// returns a whole value with no error:
//   - between the Lstat and the open: the new value, after a second try;
//   - after the open, before Stat: the old value of the open file, in one try;
//   - before the rename, when the temporary file is written: the old value (the
//     Load runs first, then the rename).
//
// After the Store returns, Load gives the new value.
func TestTS16LoadDuringStoreOfTheSameKeyGivesAWholeValue(t *testing.T) {
	ctx := context.Background()
	oldValue := bytes.Repeat([]byte("o"), 1500)
	newValue := bytes.Repeat([]byte("nm"), 2500)
	setup := func(t *testing.T) *Store {
		s, _ := newStore(t)
		mustNil(t, s.Store(ctx, "kd/key", oldValue))
		return s
	}
	load := func(t *testing.T, s *Store, want []byte) {
		t.Helper()
		if b, err := s.Load(ctx, "kd/key"); err != nil || !bytes.Equal(b, want) {
			t.Fatalf("Load = %d bytes, %v; want the %d bytes of the whole value", len(b), err, len(want))
		}
	}

	t.Run("rename between the Lstat and the open", func(t *testing.T) {
		s := setup(t)
		calls := 0
		safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(name string) {
			if name == "key" {
				if calls++; calls == 1 {
					mustNil(t, s.Store(ctx, "kd/key", newValue))
				}
			}
		}})
		load(t, s, newValue)
		if calls != 2 {
			t.Errorf("the hook ran %d times, want 2", calls)
		}
	})

	// The first BeforeCheck call for the key is from Open, after Load checked.
	t.Run("rename between the Lstat of Load and the open", func(t *testing.T) {
		s := setup(t)
		calls := 0
		safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(name string) {
			if name == "key" {
				if calls++; calls == 1 {
					mustNil(t, s.Store(ctx, "kd/key", newValue))
				}
			}
		}})
		load(t, s, newValue)
		if calls != 2 {
			t.Errorf("the hook ran %d times, want 2", calls)
		}
	})

	t.Run("rename after the open, before Stat", func(t *testing.T) {
		s := setup(t)
		calls := 0
		safefiletest.Set(t, safefiletest.Hooks{AfterOpen: func(name string) {
			if name == "key" {
				if calls++; calls == 1 {
					mustNil(t, s.Store(ctx, "kd/key", newValue))
				}
			}
		}})
		load(t, s, oldValue)
		if calls != 1 {
			t.Errorf("the hook ran %d times, want 1", calls)
		}
		load(t, s, newValue)
	})

	t.Run("temporary file written, not yet renamed", func(t *testing.T) {
		s := setup(t)
		calls := 0
		safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
			if step == "rename" {
				if calls++; calls == 1 {
					load(t, s, oldValue)
				}
			}
			return nil
		}})
		mustNil(t, s.Store(ctx, "kd/key", newValue))
		if calls != 1 {
			t.Errorf("the rename ran %d times, want 1", calls)
		}
		load(t, s, newValue)
	})
}

func TestTS16DeleteOfAKeyBelowAFileGivesNilAndTheKeyIsMissing(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	mustNil(t, s.Store(ctx, "f", []byte("v")))
	mustNil(t, s.Delete(ctx, "f/x"))
	mustNil(t, s.Delete(ctx, "f/x/y"))
	if s.Exists(ctx, "f/x") {
		t.Error("Exists of a key below a file is true")
	}
	_, err := s.Load(ctx, "f/x")
	wantError(t, err, "load", ruleMissing)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load error %v does not wrap fs.ErrNotExist", err)
	}
	// The file stays.
	if b, err := os.ReadFile(filepath.Join(dir, "acme/cache/f")); err != nil || string(b) != "v" {
		t.Errorf("the file f holds %q, %v; want v", b, err)
	}
}

func TestTS16StoreOverAKeyFileThatIsALinkGivesTheLinkRule(t *testing.T) {
	s, dir := newStore(t)
	target := outside(t, dir)
	mustNil(t, os.Symlink(target, filepath.Join(dir, "acme/cache/linkfile")))
	err := s.Store(context.Background(), "linkfile", []byte("changed"))
	wantError(t, err, "store", ruleLink)
	noMarker(t, err, "linkfile")
	unchanged(t, target)
}

func TestTS16LoadRefusesAKeyFileWithMoreThanOneLink(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, os.Link(target, filepath.Join(cache, "hl-outside")))
	mustNil(t, s.Store(ctx, "inside", []byte("v")))
	mustNil(t, os.Link(filepath.Join(cache, "inside"), filepath.Join(cache, "hl-inside")))
	for _, key := range []string{"hl-outside", "hl-inside", "inside"} {
		b, err := s.Load(ctx, key)
		if b != nil {
			t.Errorf("Load(%q) returned %d bytes", key, len(b))
		}
		wantError(t, err, "load", ruleLinks)
		noMarker(t, err, key)
	}
	unchanged(t, target)
}

func TestTS16LoadRefusesAKeyFileWithGroupOrOtherBits(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	cache := filepath.Join(dir, "acme/cache")
	for _, mode := range []fs.FileMode{0o644, 0o640, 0o604, 0o660, 0o666, 0o610} {
		mustNil(t, s.Store(ctx, "key", []byte(marker)))
		mustNil(t, os.Chmod(filepath.Join(cache, "key"), mode))
		b, err := s.Load(ctx, "key")
		if b != nil {
			t.Errorf("Load of mode %o returned %d bytes", mode, len(b))
		}
		wantError(t, err, "load", ruleFileMode)
		noMarker(t, err, "key")
		mustNil(t, os.Remove(filepath.Join(cache, "key")))
	}
	unchanged(t, target)
}

func TestTS16LoadRefusesAKeyFileOfAnotherOwner(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	mustNil(t, s.Store(ctx, "key", []byte(marker)))
	mustNil(t, s.Store(ctx, "key2", []byte("v")))
	setOtherOwner(t, filepath.Join(dir, "acme/cache/key"))
	b, err := s.Load(ctx, "key")
	if b != nil {
		t.Errorf("Load returned %d bytes", len(b))
	}
	wantError(t, err, "load", ruleFileOwner)
	noMarker(t, err, "key")
	// The hook selects one inode: a second key in the same directory still loads.
	if b, err := s.Load(ctx, "key2"); err != nil || string(b) != "v" {
		t.Errorf("Load of the second key = %q, %v", b, err)
	}
	// Stat and Exists refuse the key file of another owner, as Load does. They
	// accept the second key.
	_, err = s.Stat(ctx, "key")
	wantError(t, err, "stat", ruleFileOwner)
	if s.Exists(ctx, "key") {
		t.Error("Exists is true for a key file of another owner")
	}
	if _, err := s.Stat(ctx, "key2"); err != nil {
		t.Errorf("Stat of the second key = %v", err)
	}
	if !s.Exists(ctx, "key2") {
		t.Error("Exists is false for the second key")
	}
	unchanged(t, target)
}

func TestTS16DirectoryOfAnotherUserIsRefused(t *testing.T) {
	ctx := context.Background()
	// A key directory, and a key directory that has the name of the parent of the
	// cache directory.
	for _, kd := range []string{"kd", "acme"} {
		t.Run("key directory "+kd, func(t *testing.T) {
			s, dir := newStore(t)
			target := outside(t, dir)
			mustNil(t, s.Store(ctx, kd+"/key", []byte("v")))
			mustNil(t, s.Store(ctx, "other/key", []byte("v")))
			setOtherOwner(t, filepath.Join(dir, "acme/cache", kd))
			_, err := s.Load(ctx, kd+"/key")
			wantError(t, err, "load", ruleOwner)
			wantError(t, s.Store(ctx, kd+"/key2", []byte("v")), "store", ruleOwner)
			// The hook selects one inode: a key in another key directory still loads.
			if b, err := s.Load(ctx, "other/key"); err != nil || string(b) != "v" {
				t.Errorf("Load in another key directory = %q, %v", b, err)
			}
			unchanged(t, target)
		})
	}
	t.Run("parent of the cache directory", func(t *testing.T) {
		s, dir := newStore(t)
		target := outside(t, dir)
		mustNil(t, s.Store(ctx, "key", []byte("v")))
		state, err := os.OpenRoot(dir)
		mustNil(t, err)
		defer state.Close()
		setOtherOwner(t, filepath.Join(dir, "acme"))
		o, err := Open(state, "acme/cache")
		if err == nil {
			o.Close()
		}
		wantError(t, err, "open", ruleOwner)
		// The open store checks the cache directory and the directories below it,
		// not the parent.
		if b, err := s.Load(ctx, "key"); err != nil || string(b) != "v" {
			t.Errorf("Load by the open store = %q, %v", b, err)
		}
		unchanged(t, target)
	})
}

func TestTS16LoadRefusesAKeyFileWithASetuidSetgidOrStickyBit(t *testing.T) {
	ctx := context.Background()
	for _, bit := range []struct {
		name string
		mode fs.FileMode
	}{{"sticky", os.ModeSticky}, {"setgid", os.ModeSetgid}, {"setuid", os.ModeSetuid}} {
		t.Run(bit.name, func(t *testing.T) {
			s, dir := newStore(t)
			target := outside(t, dir)
			mustNil(t, s.Store(ctx, "key", []byte(marker)))
			p := filepath.Join(dir, "acme/cache/key")
			mustNil(t, os.Chmod(p, 0o600|bit.mode))
			if fi, err := os.Lstat(p); err != nil || fi.Mode()&bit.mode == 0 {
				t.Skipf("the system did not set the %s bit: %v, %v", bit.name, fi, err)
			}
			// The mode is 0600 with one setuid, setgid or sticky bit. No group or
			// other bit is set. So the rule for that bit applies, not the rule for
			// the mode.
			b, err := s.Load(ctx, "key")
			if b != nil {
				t.Errorf("Load returned %d bytes", len(b))
			}
			wantError(t, err, "load", ruleFileSpecial)
			noMarker(t, err, "key")
			_, err = s.Stat(ctx, "key")
			wantError(t, err, "stat", ruleFileSpecial)
			if s.Exists(ctx, "key") {
				t.Error("Exists is true for a key file that Load refuses")
			}
			unchanged(t, target)
		})
	}
}

// badKeyFile is a key file that Load refuses, with the rule.
type badKeyFile struct {
	key, rule string
}

// badKeyFiles makes four key files that Load refuses. Two are the names of a file
// with a second hard link in the cache ("inside" and "hl-inside"). One is a hard
// link to the outside file. The hook gives it another owner too, and the link
// rule comes first. One is a file with mode 0644.
func badKeyFiles(t *testing.T, s *Store, dir, target string) []badKeyFile {
	t.Helper()
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, s.Store(context.Background(), "inside", []byte("v")))
	mustNil(t, os.Link(filepath.Join(cache, "inside"), filepath.Join(cache, "hl-inside")))
	mustNil(t, os.Link(target, filepath.Join(cache, "hl-outside")))
	mustNil(t, s.Store(context.Background(), "wide", []byte("v")))
	mustNil(t, os.Chmod(filepath.Join(cache, "wide"), 0o644))
	setOtherOwner(t, filepath.Join(cache, "hl-outside"))
	return []badKeyFile{{"inside", ruleLinks}, {"hl-inside", ruleLinks}, {"hl-outside", ruleLinks}, {"wide", ruleFileMode}}
}

func TestTS16StatAndExistsRefuseAKeyFileThatLoadRefuses(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	for _, bad := range badKeyFiles(t, s, dir, target) {
		_, err := s.Stat(ctx, bad.key)
		wantError(t, err, "stat", bad.rule)
		noMarker(t, err, bad.key)
		if s.Exists(ctx, bad.key) {
			t.Errorf("Exists(%q) is true", bad.key)
		}
		_, err = s.Load(ctx, bad.key)
		wantError(t, err, "load", bad.rule)
	}
	unchanged(t, target)

	// A key file of maxValue+1 bytes written on the host path: Load refuses it for
	// its size, so Stat and Exists refuse it too. A file of exactly maxValue bytes
	// is valid for all three.
	cache := filepath.Join(dir, "acme/cache")
	mustNil(t, os.WriteFile(filepath.Join(cache, "big"), bytes.Repeat([]byte("x"), maxValue+1), 0o600))
	mustNil(t, os.WriteFile(filepath.Join(cache, "exact"), bytes.Repeat([]byte("x"), maxValue), 0o600))
	_, err := s.Stat(ctx, "big")
	wantError(t, err, "stat", ruleSize)
	if s.Exists(ctx, "big") {
		t.Error("Exists is true for a key file above the size cap")
	}
	_, err = s.Load(ctx, "big")
	wantError(t, err, "load", ruleSize)
	if _, err := s.Stat(ctx, "exact"); err != nil {
		t.Errorf("Stat of a key file at the size cap = %v", err)
	}
	if !s.Exists(ctx, "exact") {
		t.Error("Exists is false for a key file at the size cap")
	}
	if b, err := s.Load(ctx, "exact"); err != nil || len(b) != maxValue {
		t.Errorf("Load of a key file at the size cap = %d bytes, %v", len(b), err)
	}
}

// Open is best effort when it removes leftover files. It does not fail, and it
// does not go into a directory that it cannot open or that fails the directory
// rules.
func TestTS16OpenSkipsADirectoryThatFailsTheRulesAndGoesOn(t *testing.T) {
	// Root can open a directory with mode 0000, so only that case needs another user.
	closedCase := os.Geteuid() != 0
	ctx := context.Background()
	first, dir := newStore(t)
	mustNil(t, first.Store(ctx, "good/real", []byte("v")))
	mustNil(t, first.Close())
	cache := filepath.Join(dir, "acme/cache")
	tmpIn := func(d string) string { return filepath.Join(cache, d, tmpPrefix+"left") }
	touch := func(p string) { mustNil(t, os.WriteFile(p, nil, 0o600)) }

	// (a) a key directory with mode 0755 and a leftover file.
	mustNil(t, os.Mkdir(filepath.Join(cache, "wide"), 0o700))
	touch(tmpIn("wide"))
	mustNil(t, os.Chmod(filepath.Join(cache, "wide"), 0o755))
	// (b) a key directory with mode 0000 and a leftover file. The cleanup gives the
	// mode back, so that t.TempDir can remove the directory.
	if closedCase {
		mustNil(t, os.Mkdir(filepath.Join(cache, "closed"), 0o700))
		touch(tmpIn("closed"))
		mustNil(t, os.Chmod(filepath.Join(cache, "closed"), 0))
		t.Cleanup(func() { os.Chmod(filepath.Join(cache, "closed"), 0o700) })
	}
	// (c) a directory with a name that starts with tmpPrefix and is not empty. Its
	// file also starts with tmpPrefix, so a walk that enters the directory removes it.
	mustNil(t, os.Mkdir(filepath.Join(cache, tmpPrefix+"dir"), 0o700))
	touch(filepath.Join(cache, tmpPrefix+"dir", tmpPrefix+"inner"))
	// (e) an empty directory with a name that starts with tmpPrefix.
	mustNil(t, os.Mkdir(filepath.Join(cache, tmpPrefix+"empty"), 0o700))
	// (d) a good key directory with a leftover file.
	touch(tmpIn("good"))

	state, err := os.OpenRoot(dir)
	mustNil(t, err)
	defer state.Close()
	s, err := Open(state, "acme/cache")
	if err != nil {
		t.Fatalf("Open = %v, want nil", err)
	}
	defer s.Close()

	if _, err := os.Lstat(tmpIn("good")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open did not remove the leftover file in the good key directory: %v", err)
	}
	if _, err := os.Lstat(tmpIn("wide")); err != nil {
		t.Errorf("Open removed the leftover file in the key directory with mode 0755, but it must skip that directory: %v", err)
	}
	// Remove cannot remove a directory that is not empty, so the directory stays.
	// The walk does not go into it, so its leftover-named file stays too.
	if _, err := os.Lstat(filepath.Join(cache, tmpPrefix+"dir")); err != nil {
		t.Errorf("the directory %sdir is gone, but it holds the file %sinner: %v", tmpPrefix, tmpPrefix, err)
	}
	if _, err := os.Lstat(filepath.Join(cache, tmpPrefix+"dir", tmpPrefix+"inner")); err != nil {
		t.Errorf("the file %sinner in the directory %sdir is gone: %v", tmpPrefix, tmpPrefix, err)
	}
	// Remove removes an empty directory, so Open removes this one.
	if _, err := os.Lstat(filepath.Join(cache, tmpPrefix+"empty")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open did not remove the empty directory %sempty: %v", tmpPrefix, err)
	}
	if closedCase {
		mustNil(t, os.Chmod(filepath.Join(cache, "closed"), 0o700))
		if _, err := os.Lstat(tmpIn("closed")); err != nil {
			t.Errorf("Open removed the leftover file in the key directory with mode 0000, but it must skip that directory: %v", err)
		}
	}
	if b, err := s.Load(ctx, "good/real"); err != nil || string(b) != "v" {
		t.Errorf("Load = %q, %v", b, err)
	}
}

func TestTS16DeleteRemovesAKeyFileThatLoadRefuses(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	target := outside(t, dir)
	for _, bad := range badKeyFiles(t, s, dir, target) {
		mustNil(t, s.Delete(ctx, bad.key))
		if _, err := os.Lstat(filepath.Join(dir, "acme/cache", bad.key)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Delete(%q) left the name: %v", bad.key, err)
		}
	}
	unchanged(t, target)
}

func TestTS16DirectoryWithSetuidSetgidOrStickyBitIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, bit := range []struct {
		name string
		mode fs.FileMode
	}{{"sticky", os.ModeSticky}, {"setgid", os.ModeSetgid}, {"setuid", os.ModeSetuid}} {
		t.Run(bit.name, func(t *testing.T) {
			s, dir := newStore(t)
			target := outside(t, dir)
			mustNil(t, s.Store(ctx, "kd/key", []byte("v")))
			kd := filepath.Join(dir, "acme/cache/kd")
			mustNil(t, os.Chmod(kd, 0o700|bit.mode))
			if fi, err := os.Lstat(kd); err != nil || fi.Mode()&bit.mode == 0 {
				t.Skipf("the system did not set the %s bit: %v, %v", bit.name, fi, err)
			}
			_, err := s.Load(ctx, "kd/key")
			// The mode is 0700 with one special bit. No group or other bit is set,
			// so the rule for these bits applies, not the rule for the mode.
			wantError(t, err, "load", ruleSpecial)
			wantError(t, s.Store(ctx, "kd/key2", []byte("v")), "store", ruleSpecial)
			unchanged(t, target)
		})
	}
}

// breakDir is one way to make a directory fail one rule of the directory check.
type breakDir struct {
	name  string
	rule  string
	apply func(t *testing.T, p string)
}

var breakDirs = []breakDir{
	{"link", ruleLink, func(t *testing.T, p string) {
		mustNil(t, os.Rename(p, p+"-real"))
		mustNil(t, os.Symlink(filepath.Base(p)+"-real", p))
	}},
	{"mode", ruleMode, func(t *testing.T, p string) { mustNil(t, os.Chmod(p, 0o755)) }},
	{"owner", ruleOwner, func(t *testing.T, p string) { setOtherOwner(t, p) }},
	{"not a directory", ruleNotDir, func(t *testing.T, p string) {
		mustNil(t, os.RemoveAll(p))
		mustNil(t, os.WriteFile(p, nil, 0o600))
	}},
}

// wantError fails unless err is an *Error with the operation op and the rule.
func wantError(t *testing.T, err error, op, rule string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Errorf("%s: error %v is not an *Error", op, err)
	} else if e.Op != op || e.Rule != rule {
		t.Errorf("%s: error has operation %q and rule %q, want %q", op, e.Op, e.Rule, rule)
	}
}

func TestTS16DirectoryRuleErrorsNameTheOperation(t *testing.T) {
	for _, tc := range breakDirs {
		t.Run(tc.name, func(t *testing.T) {
			s, dir := newStore(t)
			ctx := context.Background()
			mustNil(t, s.Store(ctx, "kd/key", []byte("v")))
			tc.apply(t, filepath.Join(dir, "acme/cache/kd"))
			// A key below a file cannot exist, so Load and Stat give the rule for
			// a missing key, and Delete gives nil.
			readRule := tc.rule
			if tc.rule == ruleNotDir {
				readRule = ruleMissing
			}
			_, err := s.Load(ctx, "kd/key")
			wantError(t, err, "load", readRule)
			wantError(t, s.Store(ctx, "kd/key2", []byte("v")), "store", tc.rule)
			_, err = s.Stat(ctx, "kd/key")
			wantError(t, err, "stat", readRule)
			_, err = s.List(ctx, "kd", false)
			wantError(t, err, "list", tc.rule)
			if tc.rule == ruleNotDir {
				mustNil(t, s.Delete(ctx, "kd/key"))
			} else {
				wantError(t, s.Delete(ctx, "kd/key"), "delete", tc.rule)
			}
		})
		t.Run(tc.name+" in Open", func(t *testing.T) {
			_, dir := newStore(t)
			state, err := os.OpenRoot(dir)
			mustNil(t, err)
			defer state.Close()
			tc.apply(t, filepath.Join(dir, "acme/cache"))
			o, err := Open(state, "acme/cache")
			if err == nil {
				o.Close()
			}
			wantError(t, err, "open", tc.rule)
		})
	}
}

func TestTS16ErrorsNeverHoldKeyMarkerBytes(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	cache := filepath.Join(dir, "acme/cache")
	// A key marker file that is too big, and a key marker file in a directory
	// with open group bits.
	mustNil(t, os.WriteFile(filepath.Join(cache, "marker"), []byte(strings.Repeat(marker, 4000)), 0o600))
	_, err := s.Load(ctx, "marker")
	noMarker(t, err, "marker")
	mustNil(t, os.Mkdir(filepath.Join(cache, "dirkey"), 0o700))
	mustNil(t, os.Chmod(filepath.Join(cache, "dirkey"), 0o755))
	mustNil(t, os.WriteFile(filepath.Join(cache, "dirkey", "marker"), []byte(marker), 0o600))
	_, err = s.Load(ctx, "dirkey/marker")
	noMarker(t, err, "marker")
	_, err = s.List(ctx, "dirkey", true)
	noMarker(t, err, "marker")
}

// A directory with mode 0777 replaces a key directory after the check.
func TestTS16LeftoverWalkSkipsADirectorySwappedAfterTheCheck(t *testing.T) {
	s, dir := newStore(t)
	mustNil(t, s.Store(context.Background(), "kd/key", []byte("v")))
	kd := filepath.Join(dir, "acme/cache/kd")
	fi, err := os.Lstat(kd)
	mustNil(t, err)
	id, _ := safefile.Identity(fi)
	swapped := false
	safefiletest.Set(t, safefiletest.Hooks{OtherOwner: func(f safefile.FileID) bool {
		if f == id && !swapped {
			swapped = true
			mustNil(t, os.Rename(kd, kd+"-old"))
			mustNil(t, os.Mkdir(kd, 0o700))
			mustNil(t, os.Chmod(kd, 0o777))
			mustNil(t, os.WriteFile(filepath.Join(kd, tmpPrefix+"x"), nil, 0o600))
		}
		return false
	}})
	s.removeTemporary(nil)
	_, err = os.Lstat(filepath.Join(kd, tmpPrefix+"x"))
	if !swapped || err != nil {
		t.Errorf("swapped = %v, leftover file: %v; want true, nil", swapped, err)
	}
}

// The key gets mode 0644, so Open refuses it. Then a Store replaces the file.
func TestTS16LoadTriesAgainWhenARefusedFileIsReplacedAfterTheCheck(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	mustNil(t, s.Store(ctx, "key", []byte("good1")))
	calls := 0
	safefiletest.Set(t, safefiletest.Hooks{BeforeCheck: func(string) {
		if calls++; calls == 1 {
			mustNil(t, os.Chmod(filepath.Join(dir, "acme/cache/key"), 0o644))
		}
	}, AfterOpen: func(string) {
		if calls == 1 {
			mustNil(t, s.Store(ctx, "key", []byte("good2")))
		}
	}})
	if b, err := s.Load(ctx, "key"); err != nil || string(b) != "good2" {
		t.Errorf("Load = %q, %v; want good2", b, err)
	}
}

// The key file does not change. The hook gives another owner at the second
// owner check of the file, the check of the open file. Load must not try again.
func TestTS16LoadRefusesAKeyFileThatOnlyTheOpenFileFails(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	mustNil(t, s.Store(ctx, "key", []byte("v")))
	fi, err := os.Lstat(filepath.Join(dir, "acme/cache/key"))
	mustNil(t, err)
	id, _ := safefile.Identity(fi)
	calls := 0
	safefiletest.Set(t, safefiletest.Hooks{OtherOwner: func(f safefile.FileID) bool {
		if f == id {
			calls++
		}
		return f == id && calls == 2
	}})
	_, err = s.Load(ctx, "key")
	wantError(t, err, "load", ruleFileOwner)
	if calls != 2 {
		t.Errorf("the hook ran %d times for the key file; want 2", calls)
	}
}

// The hook replaces a key directory after its check. The new one is a new
// directory, a link to another directory, or a link to itself.
func TestTS16LoadHandlesAKeyDirectoryThatIsReplacedAfterTheCheck(t *testing.T) {
	s, dir := newStore(t)
	ctx := context.Background()
	p := func(kd string) string { return filepath.Join(dir, "acme/cache", kd) }
	for _, kd := range []string{"a", "b", "c", "sibling"} {
		mustNil(t, s.Store(ctx, kd+"/key", []byte(kd)))
	}
	var swap func()
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(string) {
		if f := swap; f != nil {
			swap = nil
			f()
		}
	}})
	swap = func() {
		mustNil(t, os.Rename(p("a"), p("a-old")))
		mustNil(t, os.Mkdir(p("a"), 0o700))
		mustNil(t, os.WriteFile(p("a/key"), []byte("new"), 0o600))
	}
	b, err := s.Load(ctx, "a/key")
	if err != nil || string(b) != "new" || swap != nil {
		t.Errorf("Load of a new directory = %q, %v; want new", b, err)
	}
	swap = func() {
		mustNil(t, os.Rename(p("b"), p("b-old")))
		mustNil(t, os.Symlink("sibling", p("b")))
	}
	_, err = s.Load(ctx, "b/key")
	wantError(t, err, "load", ruleLink)
	swap = func() {
		mustNil(t, os.Rename(p("c"), p("c-old")))
		mustNil(t, os.Symlink("c-old", p("c")))
	}
	b, err = s.Load(ctx, "c/key")
	if err != nil || string(b) != "c" || swap != nil {
		t.Errorf("Load by a link to the checked directory = %q, %v; want c", b, err)
	}
}
