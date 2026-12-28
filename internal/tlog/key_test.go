package tlog

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

const testOrigin = "phantom/test"

func newState(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, dir
}

func testLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func newKeyText(t *testing.T, name string) string {
	t.Helper()
	skey, _, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	return skey
}

// putKey writes the key file with an exact mode (the umask does not matter).
func putKey(t *testing.T, dir, text string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, keyName)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	// A file left by an earlier call can be read-only (0400); a non-root owner
	// cannot open it for write, so remove it first.
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// secretsOf returns what must never be output: the key text, its base64 part,
// and the seed in base64.
func secretsOf(text string) []string {
	out := []string{strings.TrimSpace(text)}
	// PRIVATE+KEY+name+hash+base64; the base64 part can have a "+" itself.
	if parts := strings.SplitN(strings.TrimSpace(text), "+", 5); len(parts) == 5 {
		out = append(out, parts[4])
		if raw, err := base64.StdEncoding.DecodeString(parts[4]); err == nil && len(raw) > 1 {
			out = append(out, base64.StdEncoding.EncodeToString(raw[1:]))
		}
	}
	return out
}

func assertNoSecret(t *testing.T, what, s string, secrets []string) {
	t.Helper()
	for _, sec := range secrets {
		if sec != "" && strings.Contains(s, sec) {
			t.Errorf("%s contains key material", what)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	must(t, os.Symlink(target, link))
}

func mustFifo(t *testing.T, path string) {
	t.Helper()
	must(t, syscall.Mkfifo(path, 0o600))
}

// loadWithin runs LoadOrCreateSigner and fails the test if it does not return.
func loadWithin(t *testing.T, root *os.Root, log *slog.Logger, origin string, state bool, size uint64) (note.Signer, error) {
	t.Helper()
	type result struct {
		s   note.Signer
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := LoadOrCreateSigner(root, log, origin, state, size)
		done <- result{s, err}
	}()
	select {
	case r := <-done:
		return r.s, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("LoadOrCreateSigner did not return")
		return nil, nil
	}
}

// T-S-13: a key file that breaks a rule gives an error that names the path
// and the failed rule, and the signer does not start.
func TestTS13_KeyFileRules(t *testing.T) {
	good := newKeyText(t, testOrigin)
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
		text  string
		rule  string
	}{
		{"mode 0640", func(t *testing.T, dir string) { putKey(t, dir, good, 0o640) }, good, "mode must be exactly 0600"},
		{"mode 0604", func(t *testing.T, dir string) { putKey(t, dir, good, 0o604) }, good, "mode must be exactly 0600"},
		{"mode 0700", func(t *testing.T, dir string) { putKey(t, dir, good, 0o700) }, good, "mode must be exactly 0600"},
		{"second hard link", func(t *testing.T, dir string) {
			putKey(t, dir, good, 0o600)
			must(t, os.Link(filepath.Join(dir, keyName), filepath.Join(dir, keysDir, "copy.key")))
		}, good, "must have one link only"},
		{"keys with a group bit", func(t *testing.T, dir string) {
			putKey(t, dir, good, 0o600)
			must(t, os.Chmod(filepath.Join(dir, keysDir), 0o750))
		}, good, "keys must not allow group or other access"},
		{"keys with an other bit", func(t *testing.T, dir string) {
			putKey(t, dir, good, 0o600)
			must(t, os.Chmod(filepath.Join(dir, keysDir), 0o701))
		}, good, "keys must not allow group or other access"},
		{"1025 bytes", func(t *testing.T, dir string) {
			putKey(t, dir, good+strings.Repeat("\n", maxKeySize+1-len(good)), 0o600)
		}, good, "must not be larger than 1 KiB"},
		{"mode 0400", func(t *testing.T, dir string) { putKey(t, dir, good, 0o400) }, good, "mode must be exactly 0600"},
		{"larger than 1 KiB", func(t *testing.T, dir string) { putKey(t, dir, good+strings.Repeat("\n", 1100), 0o600) }, good, "must not be larger than 1 KiB"},
		{"wrong key name", func(t *testing.T, dir string) { putKey(t, dir, newKeyText(t, "other/origin"), 0o600) }, "", "key name must equal the configured origin"},
		{"malformed", func(t *testing.T, dir string) { putKey(t, dir, "PRIVATE+KEY+not-a-key", 0o600) }, "", "is not a valid note signer key"},
		{"empty", func(t *testing.T, dir string) { putKey(t, dir, "", 0o600) }, "", "is not a valid note signer key"},
		{"directory", func(t *testing.T, dir string) { must(t, os.MkdirAll(filepath.Join(dir, keyName), 0o700)) }, "", "must be a regular file"},
		{"symlink inside", func(t *testing.T, dir string) {
			putKey(t, dir, good, 0o600)
			must(t, os.Rename(filepath.Join(dir, keyName), filepath.Join(dir, keysDir, "real.key")))
			mustSymlink(t, "real.key", filepath.Join(dir, keyName))
		}, good, "must be a regular file and not a symlink"},
		{"keys is a symlink inside the root", func(t *testing.T, dir string) {
			must(t, os.Mkdir(filepath.Join(dir, "tlog"), 0o700))
			putKey(t, filepath.Join(dir, "tlog"), good, 0o600)
			must(t, os.Rename(filepath.Join(dir, "tlog", keysDir), filepath.Join(dir, "tlog", "k")))
			mustSymlink(t, "tlog/k", filepath.Join(dir, keysDir))
		}, good, "keys must be a real directory and not a symlink"},
		{"keys is a regular file", func(t *testing.T, dir string) {
			must(t, os.WriteFile(filepath.Join(dir, keysDir), nil, 0o600))
		}, "", "keys must be a real directory and not a symlink"},
		{"keys swapped during its open", func(t *testing.T, dir string) {
			putKey(t, dir, good, 0o600)
			safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(name string) {
				if name == keysDir {
					must(t, os.Rename(filepath.Join(dir, keysDir), filepath.Join(dir, "keys.old")))
					must(t, os.Mkdir(filepath.Join(dir, keysDir), 0o700))
				}
			}})
		}, good, "keys changed between the check and the open"},
		{"FIFO at the key path", func(t *testing.T, dir string) {
			must(t, os.Mkdir(filepath.Join(dir, keysDir), 0o700))
			mustFifo(t, filepath.Join(dir, keyName))
		}, "", "must be a regular file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, dir := newState(t)
			tc.setup(t, dir)
			log, buf := testLogger()
			s, err := loadWithin(t, root, log, testOrigin, true, 1)
			if err == nil || s != nil {
				t.Fatalf("got signer %v, error %v; want an error", s, err)
			}
			if !strings.Contains(err.Error(), keyName) {
				t.Errorf("error does not name the path: %v", err)
			}
			if !strings.Contains(err.Error(), tc.rule) {
				t.Errorf("error %q does not have the rule %q", err, tc.rule)
			}
			secrets := append(secretsOf(tc.text), secretsOf(good)...)
			assertNoSecret(t, "error", err.Error(), secrets)
			assertNoSecret(t, "log", buf.String(), secrets)
		})
	}
}

// T-S-13: a symlink that points outside the state directory is an error, and
// the outside file is not opened. The outside file is a FIFO: an open for read
// would block.
func TestTS13_SymlinkOutside(t *testing.T) {
	for _, link := range []string{"file", "keys directory"} {
		t.Run(link, func(t *testing.T) {
			root, dir := newState(t)
			outside := t.TempDir()
			fifo := filepath.Join(outside, "checkpoint.key")
			mustFifo(t, fifo)
			if link == "file" {
				must(t, os.Mkdir(filepath.Join(dir, keysDir), 0o700))
				mustSymlink(t, fifo, filepath.Join(dir, keyName))
			} else {
				mustSymlink(t, outside, filepath.Join(dir, keysDir))
			}
			if _, err := loadWithin(t, root, nil, testOrigin, true, 1); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

// otherOwner is a hook that makes the file or directory at path look like it
// has another owner. The test cannot make such a file without root.
func otherOwner(t *testing.T, path string) func(safefile.FileID) bool {
	t.Helper()
	fi, err := os.Lstat(path)
	must(t, err)
	want, ok := safefile.Identity(fi)
	if !ok {
		t.Fatal("no identity")
	}
	return func(id safefile.FileID) bool { return id == want }
}

// T-S-13: the owner of the key file and of the keys directory must be the
// effective user.
func TestTS13_OwnerMismatch(t *testing.T) {
	for _, tc := range []struct{ name, path, rule string }{
		{"key file", keyName, "checkpoint key"},
		{"keys directory", keysDir, "keys must be owned by the user that runs the sensor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, dir := newState(t)
			putKey(t, dir, newKeyText(t, testOrigin), 0o600)
			safefiletest.Set(t, safefiletest.Hooks{OtherOwner: otherOwner(t, filepath.Join(dir, tc.path))})
			_, err := LoadOrCreateSigner(root, nil, testOrigin, true, 1)
			if err == nil || !strings.Contains(err.Error(), "owned by the user that runs the sensor") || !strings.Contains(err.Error(), tc.rule) {
				t.Fatalf("got %v; want an owner error", err)
			}
		})
	}
}

// T-S-13: a key file of 1024 bytes loads. The load reads a signer state of
// maxNoteSize bytes and refuses one byte more.
func TestTS13_SizeLimits(t *testing.T) {
	good := newKeyText(t, testOrigin)
	root, dir := newState(t)
	putKey(t, dir, good+strings.Repeat("\n", maxKeySize-len(good)), 0o600)
	if _, err := loadWithin(t, root, nil, testOrigin, true, 1); err != nil {
		t.Errorf("key of %d bytes: %v", maxKeySize, err)
	}
	path := filepath.Join(dir, stateName)
	must(t, os.WriteFile(path, bytes.Repeat([]byte("x"), maxNoteSize), 0o600))
	if b, ok, err := readState(root); err != nil || !ok || len(b) != maxNoteSize {
		t.Errorf("state at the limit: %d bytes, %v, %v", len(b), ok, err)
	}
	must(t, os.WriteFile(path, bytes.Repeat([]byte("x"), maxNoteSize+1), 0o600))
	if _, _, err := readState(root); !errors.Is(err, safefile.ErrSize) || !strings.Contains(err.Error(), "must not be larger than 1 KiB") {
		t.Errorf("state above the limit: %v", err)
	}
}

// T-S-13: a key file whose second hard link is the temporary name of the write
// is a crash leftover. The load removes the name before the check.
func TestTS13_KeyLinkIsTemporaryName(t *testing.T) {
	root, dir, _ := firstStart(t)
	tmp := filepath.Join(dir, keyName+".tmp")
	must(t, os.Link(filepath.Join(dir, keyName), tmp))
	log, buf := testLogger()
	if _, err := loadWithin(t, root, log, testOrigin, true, 1); err != nil {
		t.Fatalf("got %v; want the signer to load", err)
	}
	if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) || strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("temporary name: %v; log %s; want not exist and no warning", err, buf)
	}
}

// T-S-13: a FIFO renamed over a key file or the state after the check is a
// changed file. The read refuses it. The call does not block. The public key
// gives a warning and the load goes on.
func TestTS13_FifoSwapAfterCheck(t *testing.T) {
	for _, name := range []string{keyName, vkeyName, stateName} {
		t.Run(name, func(t *testing.T) {
			root, dir, _ := firstStart(t)
			fifo := filepath.Join(dir, name+".fifo")
			mustFifo(t, fifo)
			safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(got string) {
				if got == filepath.Base(name) {
					must(t, os.Rename(fifo, filepath.Join(dir, name)))
				}
			}})
			log, buf := testLogger()
			err := within(t, func() error {
				if name == stateName {
					_, _, err := SignerState(root)
					return err
				}
				_, err := LoadOrCreateSigner(root, log, testOrigin, true, 1)
				return err
			})
			if warned := strings.Contains(buf.String(), "public key file cannot be checked"); (name == vkeyName) != (err == nil) || warned != (name == vkeyName) ||
				(err != nil && !strings.Contains(err.Error(), "changed between the check and the read")) {
				t.Errorf("error %v, log %s; want the changed-file error (a warning for the public key)", err, buf)
			}
		})
	}
}

// T-S-13: a keys directory that an in-root symlink replaces after the check is
// not read through. The key and the public key use the directory that the check
// opened. The rewrite of the public key logs no warning.
func TestTS13_KeysSwapAfterCheck(t *testing.T) {
	root, dir, _ := firstStart(t)
	s0, err := LoadOrCreateSigner(root, nil, testOrigin, true, 1)
	must(t, err)
	evil := filepath.Join(dir, "evil")
	must(t, os.Mkdir(evil, 0o700))
	must(t, os.WriteFile(filepath.Join(evil, keyFile), []byte(newKeyText(t, testOrigin)), 0o600))
	must(t, os.Remove(filepath.Join(dir, vkeyName)))
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(name string) {
		if name == keyFile {
			must(t, os.Rename(filepath.Join(dir, keysDir), filepath.Join(dir, "real")))
			mustSymlink(t, "evil", filepath.Join(dir, keysDir))
		}
	}})
	log, buf := testLogger()
	s, err := loadWithin(t, root, log, testOrigin, true, 1)
	must(t, err)
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("the log has a warning: %s", buf)
	}
	if s.KeyHash() != s0.KeyHash() {
		t.Error("the load read the key through the swapped name")
	}
	if _, err := os.Lstat(filepath.Join(dir, "real", vkeyFile)); err != nil {
		t.Errorf("public key file in the checked directory: %v; want it written", err)
	}
	if _, err := os.Lstat(filepath.Join(evil, vkeyFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("public key file in the swapped directory: %v; want not exist", err)
	}
}

// T-S-13: the first start makes the key and the public key; the second start
// loads the same key.
func TestTS13_FirstStartAndReload(t *testing.T) {
	root, dir := newState(t)
	log, buf := testLogger()
	s1, err := LoadOrCreateSigner(root, log, testOrigin, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{keyName: 0o600, vkeyName: 0o600, keysDir: 0o700} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode %o; want %o", name, got, want)
		}
	}
	vkey, err := os.ReadFile(filepath.Join(dir, vkeyName))
	if err != nil {
		t.Fatal(err)
	}
	v, err := note.NewVerifier(strings.TrimSpace(string(vkey)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), strings.TrimSpace(string(vkey))) {
		t.Error("the log does not have the public key")
	}
	signed, err := note.Sign(&note.Note{Text: testOrigin + "\n1\nAAAA\n"}, s1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(signed, note.VerifierList(v)); err != nil {
		t.Fatalf("the public key does not verify: %v", err)
	}
	// The signer state is a signed note of the empty tree.
	msg, err := os.ReadFile(filepath.Join(dir, stateName))
	must(t, err)
	cp, err := ParseCheckpoint(msg, testOrigin, v)
	if err != nil || cp.Size != 0 || cp.Root != emptyRoot {
		t.Errorf("signer state %+v, error %v; want a verified note of size 0", cp, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, stateName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("signer state mode, error %v; want 0600", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, stateName+".tmp")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("temporary file: %v; want not exist", err)
	}

	log2, buf2 := testLogger()
	s2, err := LoadOrCreateSigner(root, log2, testOrigin, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf2.String(), "checkpoint signing key loaded") || !strings.Contains(buf2.String(), strings.TrimSpace(string(vkey))) {
		t.Error("the reload log does not have the derived public key")
	}
	signed2, err := note.Sign(&note.Note{Text: testOrigin + "\n1\nAAAA\n"}, s2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed, signed2) { // Ed25519 is deterministic
		t.Error("the second start loaded another key")
	}
}

// T-S-13: a failed write of the signer state is an error of the first start.
// The key files stay. The next start loads the key and writes no state.
func TestTS13_FirstStartStateWriteFails(t *testing.T) {
	root, dir := newState(t)
	must(t, os.MkdirAll(filepath.Join(dir, stateName+".tmp", "x"), 0o700)) // Remove cannot delete it
	if s, err := loadWithin(t, root, nil, testOrigin, false, 0); err == nil || s != nil || !strings.Contains(err.Error(), "signer state") {
		t.Fatalf("got signer %v, error %v; want a signer state error", s, err)
	}
	for _, name := range []string{keyName, vkeyName} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v; want the file to stay", name, err)
		}
	}
	must(t, os.RemoveAll(filepath.Join(dir, stateName+".tmp")))
	if _, err := loadWithin(t, root, nil, testOrigin, false, 0); err != nil {
		t.Fatalf("next start: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, stateName)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("signer state: %v; want not exist (a key with no state is a fault)", err)
	}
}

// T-S-13: a first start syncs the two key files, the keys directory and the
// state directory. Then it syncs the signer state and the state directory.
// The test compares one list of all syncs in call order.
// At each file sync, the temporary file holds the whole text.
// At each directory sync, the files of the step have their final names.
// No temporary name is left: the link or the rename is done.
func TestTS13_FirstStartSyncsEachFileAndDirectory(t *testing.T) {
	root, dir := newState(t)
	var syncs []string
	var atFile []syncedText
	dirSyncs := 0
	// The final names that the directory must hold at each directory sync.
	wantNames := [][]string{{keyFile, vkeyFile}, {keysDir}, {stateName, keysDir}}
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		switch step {
		case "sync":
			syncs = append(syncs, "file "+name)
			atFile = append(atFile, textAt(t, stepPath(dir, name)))
		case "dirsync":
			syncs = append(syncs, "dir "+name)
			names := namesIn(t, filepath.Join(dir, name))
			dirSyncs++
			if len(wantNames) > 0 {
				want := wantNames[0]
				wantNames = wantNames[1:]
				if !slices.Equal(names, want) {
					t.Errorf("directory sync %d (%s): names %q, want %q", dirSyncs, name, names, want)
				}
			}
		}
		return nil
	}})
	if _, err := loadWithin(t, root, nil, testOrigin, false, 0); err != nil {
		t.Fatal(err)
	}
	if len(atFile) != 3 {
		t.Errorf("%d file syncs, want 3", len(atFile))
	}
	for _, s := range atFile {
		s.check(t)
	}
	want := []string{
		"file checkpoint.key.tmp", "file checkpoint.vkey.tmp",
		"dir " + keysDir, "dir .",
		"file checkpoint.state.tmp", "dir .",
	}
	if !slices.Equal(syncs, want) {
		t.Errorf("syncs %q, want %q", syncs, want)
	}
}

// T-S-13: a failed sync is an error of the first start. Each case fails one
// call of one kind. The case lists the files that stay in the keys directory.
func TestTS13_FirstStartSyncFailures(t *testing.T) {
	for _, c := range []struct {
		name     string
		failFile int // the number of the file sync that fails, 0 for none
		failDir  int // the number of the directory sync that fails, 0 for none
		want     string
		keys     []string
	}{
		{"file 1", 1, 0, "cannot write the key file", nil},
		{"file 2", 2, 0, "cannot write the public key file", []string{keyFile}},
		{"dir 1", 0, 1, "cannot sync the directory", []string{keyFile, vkeyFile}},
		{"dir 2", 0, 2, "cannot sync the directory", []string{keyFile, vkeyFile}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, dir := newState(t)
			var fileCalls, dirCalls int
			safefiletest.Set(t, safefiletest.Hooks{Step: func(step, _ string) error {
				switch step {
				case "sync":
					fileCalls++
					if fileCalls == c.failFile {
						return errors.New("injected")
					}
				case "dirsync":
					dirCalls++
					if dirCalls == c.failDir {
						return errors.New("injected")
					}
				}
				return nil
			}})
			s, err := loadWithin(t, root, nil, testOrigin, false, 0)
			if err == nil || s != nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got signer %v, error %v; want %q", s, err, c.want)
			}
			if names := keysNames(t, dir); !slices.Equal(names, c.keys) {
				t.Errorf("keys directory has %q; want %q", names, c.keys)
			}
		})
	}
}

// T-S-13: the first start refuses an entry at checkpoint.state and makes no key.
func TestTS13_FirstStartRefusesExistingState(t *testing.T) {
	root, dir := newState(t)
	must(t, os.WriteFile(filepath.Join(dir, stateName), []byte("old state"), 0o600))
	s, err := loadWithin(t, root, nil, testOrigin, false, 0) // a caller that passes false
	if err == nil || s != nil || !strings.Contains(err.Error(), "signer state must not exist on the first start") {
		t.Fatalf("got signer %v, error %v; want the rule error", s, err)
	}
	_, keyErr := os.Lstat(filepath.Join(dir, keyName))
	if b, _ := os.ReadFile(filepath.Join(dir, stateName)); string(b) != "old state" || !errors.Is(keyErr, fs.ErrNotExist) {
		t.Errorf("state %q, key file error %v; want the state unchanged and no key file", b, keyErr)
	}
	if _, err := os.Lstat(filepath.Join(dir, keysDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("keys directory: %v; want not exist after a refused start", err)
	}
}

// T-S-13: an Lstat error that is not "not exist" gives its own rule and keeps
// the system error. The error names the path one time. The test removes all
// permissions of keys, so that the Lstat of a name below it fails.
func TestTS13_FirstStartLstatError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root, dir := firstStartKeysDir(t)
	must(t, os.Chmod(filepath.Join(dir, keysDir), 0))
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, keysDir), 0o700) })
	_, err := createSigner(root, nil, filepath.Join(dir, keyName), testOrigin, nil)
	if err == nil || !strings.Contains(err.Error(), "public key file cannot be examined") {
		t.Fatalf("got %v; want the cannot-be-examined rule", err)
	}
	if strings.Contains(err.Error(), "must not exist") || !errors.Is(err, syscall.EACCES) {
		t.Errorf("got %v; want the permission error as the cause", err)
	}
	if n := strings.Count(err.Error(), dir); n != 1 {
		t.Errorf("error names the path %d times; want 1: %v", n, err)
	}
	path := filepath.Join(dir, keyName)
	want := "checkpoint key " + path + ": public key file cannot be examined: permission denied"
	if err.Error() != want {
		t.Errorf("got %q; want %q", err, want)
	}
}

// T-S-13: a load gives no warning when it removes a temporary file, or when
// no temporary file exists.
func TestTS13_LoadNoWarning(t *testing.T) {
	root, dir, _ := firstStart(t)
	log, buf := testLogger()
	_, err := loadWithin(t, root, log, testOrigin, true, 1)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, keyName+".tmp"), []byte("copy"), 0o600))
	_, err = loadWithin(t, root, log, testOrigin, true, 1)
	must(t, err)
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("the log has a warning: %s", buf)
	}
	if names := keysNames(t, dir); len(names) != 2 {
		t.Errorf("keys has %v; want the key and the public key only", names)
	}
}

// T-S-13: a temporary name that Remove cannot remove gives the exact warning.
// The load succeeds. A directory that is not empty makes Remove fail for every
// user.
func TestTS13_TemporaryRemoveWarning(t *testing.T) {
	root, dir, _ := firstStart(t)
	tmp := filepath.Join(dir, keyName+".tmp")
	must(t, os.Mkdir(tmp, 0o700))
	must(t, os.WriteFile(filepath.Join(tmp, "x"), []byte("x"), 0o600))
	log, buf := testLogger()
	if _, err := loadWithin(t, root, log, testOrigin, true, 1); err != nil {
		t.Fatal(err)
	}
	want := "level=WARN msg=\"checkpoint key temporary file cannot be removed\"\n"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("the log has no exact warning: %s", buf)
	}
}

// keysNames returns the names in the keys directory.
func keysNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, keysDir))
	must(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// stepPath gives the path of the temporary file that a Step hook names. The key
// files are in keys. The notes and cursors are in the spool directory. The
// signer state is in the state directory dir.
func stepPath(dir, name string) string {
	switch {
	case strings.HasPrefix(name, "checkpoint.key"), strings.HasPrefix(name, "checkpoint.vkey"):
		return filepath.Join(dir, keysDir, name)
	case strings.HasPrefix(name, stateName):
		return filepath.Join(dir, name)
	}
	return filepath.Join(dir, spoolDir, name)
}

// textAt reads the file that a Step hook names at its sync step. The write is
// done before the sync, so the text must be whole.
func textAt(t *testing.T, path string) syncedText {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("file sync: %v", err)
	}
	return syncedText{path, string(b)}
}

// namesIn lists the directory at a directory-sync step. No name of a temporary
// file can be there: the rename and the link are done.
func namesIn(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Errorf("directory sync: %v", err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), tmpSuffix) {
			t.Errorf("directory sync of %s: %s is still there", filepath.Base(path), e.Name())
		}
		names = append(names, e.Name())
	}
	return names
}

// T-S-13: an in-root symlink replaces keys after the link of the public key
// and before the directory sync. The sync refuses it and does not follow it.
// The first start gives an error.
func TestTS13_KeysSymlinkBeforeDirectorySyncIsRefused(t *testing.T) {
	root, dir := newState(t)
	linked, swapped := false, false
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		switch {
		case step == "link" && name == vkeyFile+".tmp":
			linked = true
		case step == "remove" && linked && !swapped:
			swapped = true
			must(t, os.Rename(filepath.Join(dir, keysDir), filepath.Join(dir, "real")))
			mustSymlink(t, "real", filepath.Join(dir, keysDir))
		}
		return nil
	}})
	s, err := loadWithin(t, root, nil, testOrigin, false, 0)
	if !swapped {
		t.Fatal("the test hook did not swap the directory")
	}
	if err == nil || s != nil || !errors.Is(err, safefile.ErrSymlink) || !errors.Is(err, safefile.ErrDirSync) {
		t.Fatalf("got signer %v, error %v; want a refused directory sync of a symlink", s, err)
	}
}

// T-S-13: a crash stops the key write after the link. The removal of the
// temporary name does not run. Two links to the key stay. The next load
// removes the temporary name and loads the key. It also writes the public key.
func TestTS13_CrashAfterKeyLinkLoadsTheKey(t *testing.T) {
	root, dir := newState(t)
	linked, armed := false, true
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		switch {
		case !armed:
		case step == "link" && name == keyFile+".tmp":
			linked = true
		case step == "remove" && linked:
			return safefiletest.Crash
		}
		return nil
	}})
	if s, err := loadWithin(t, root, nil, testOrigin, false, 0); !errors.Is(err, safefiletest.Crash) || s != nil {
		t.Fatalf("got signer %v, error %v; want the crash", s, err)
	}
	if names := keysNames(t, dir); !slices.Equal(names, []string{keyFile, keyFile + ".tmp"}) {
		t.Fatalf("keys has %q; want the key and its temporary name", names)
	}
	armed = false
	s, err := loadWithin(t, root, nil, testOrigin, true, 1)
	if err != nil || s == nil || s.Name() != testOrigin {
		t.Fatalf("got signer %v, error %v; want the key to load", s, err)
	}
	if names := keysNames(t, dir); !slices.Equal(names, []string{keyFile, vkeyFile}) {
		t.Errorf("keys has %q; want the key and the public key", names)
	}
}

// T-S-13: a start removes each leftover temporary name. The names are the
// public key and the signer state, with one suffix or two. A first start and a
// load do the same.
func TestTS13_StartSweepsLeftoverTemporaryNames(t *testing.T) {
	leftovers := []string{vkeyName + ".tmp", stateName + ".tmp", stateName + ".tmp.tmp"}
	for _, first := range []bool{true, false} {
		name := "load"
		if first {
			name = "first start"
		}
		t.Run(name, func(t *testing.T) {
			var root *os.Root
			var dir string
			if first {
				root, dir = firstStartKeysDir(t)
			} else {
				root, dir, _ = firstStart(t)
			}
			for _, name := range leftovers {
				must(t, os.WriteFile(filepath.Join(dir, name), []byte("left by a crash"), 0o600))
			}
			log, buf := testLogger()
			size := uint64(1)
			if first {
				size = 0
			}
			if _, err := loadWithin(t, root, log, testOrigin, !first, size); err != nil {
				t.Fatal(err)
			}
			for _, name := range leftovers {
				if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s: %v; want not exist", name, err)
				}
			}
			if strings.Contains(buf.String(), "level=WARN") {
				t.Errorf("the log has a warning: %s", buf)
			}
		})
	}
}

// T-S-13: a leftover temporary name of the signer state that Remove cannot
// remove gives one fixed warning with no path. The start succeeds.
func TestTS13_StartSweepRemoveWarning(t *testing.T) {
	root, dir, _ := firstStart(t)
	stuck := filepath.Join(dir, stateName+".tmp")
	must(t, os.MkdirAll(filepath.Join(stuck, "x"), 0o700))
	log, buf := testLogger()
	if _, err := loadWithin(t, root, log, testOrigin, true, 1); err != nil {
		t.Fatal(err)
	}
	want := "level=WARN msg=\"checkpoint signer state temporary file cannot be removed\"\n"
	if got := buf.String(); strings.Count(got, "level=WARN") != 1 || !strings.Contains(got, want) || strings.Contains(got, dir) {
		t.Errorf("the log has no exact warning, or has a path: %s", got)
	}
}

// replaceMatrixSteps are the steps of Replace where a test stops the write.
// Each name is the step name that the Step hook gets.
var replaceMatrixSteps = []string{"remove", "create", "write", "sync", "close", "rename", "dirsync"}

// crashAt returns a Step hook that stops the write at the first call of step.
// The hook gives Crash one time. It sets *crashed when it does.
func crashAt(step string, crashed *bool) func(string, string) error {
	return func(got, _ string) error {
		if got == step && !*crashed {
			*crashed = true
			return safefiletest.Crash
		}
		return nil
	}
}

// T-S-38: a crash can stop the signer state write at each step. The final name
// then holds the old or the new bytes, never a part. The next write and the
// next start remove the temporary file.
func TestTS38_SignerStateWriteCrashMatrix(t *testing.T) {
	const next = "new state bytes"
	for _, step := range replaceMatrixSteps {
		for _, again := range []string{"write", "start"} {
			t.Run(step+"/"+again, func(t *testing.T) {
				root, dir, _ := firstStart(t)
				old, err := os.ReadFile(filepath.Join(dir, stateName))
				must(t, err)
				crashed := false
				safefiletest.Set(t, safefiletest.Hooks{Step: crashAt(step, &crashed)})
				if err := writeState(root, []byte(next), nil); err == nil || !crashed {
					t.Fatalf("write: error %v, crashed %v; want the crash", err, crashed)
				}
				got, err := os.ReadFile(filepath.Join(dir, stateName))
				must(t, err)
				if !bytes.Equal(got, old) && string(got) != next {
					t.Fatalf("state %q after a crash at %s; want the old or the new bytes", got, step)
				}
				if again == "write" {
					must(t, writeState(root, []byte(next), nil))
				} else if _, err := loadWithin(t, root, nil, testOrigin, true, 1); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(filepath.Join(dir, stateName+".tmp")); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("temporary file after the %s: %v; want not exist", again, err)
				}
			})
		}
	}
}

// T-S-13: a failure after the sync and before the link leaves no final key
// name. The next first start makes a key, and a reload loads it.
func TestTS13_CrashBeforeLink(t *testing.T) {
	root, dir := newState(t)
	called, armed := false, true
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if !armed || step != "link" {
			return nil
		}
		called = true
		tmp, err := os.ReadFile(filepath.Join(dir, keysDir, keyFile+".tmp"))
		if err != nil || !strings.HasPrefix(string(tmp), "PRIVATE+KEY+") {
			t.Errorf("temporary file %q, error %v; want the synced key text", tmp, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, keyName)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("final key name: %v; want not exist before the link", err)
		}
		return errors.New("injected crash")
	}})
	if s, err := loadWithin(t, root, nil, testOrigin, false, 0); err == nil || s != nil {
		t.Fatalf("got signer %v, error %v; want an error", s, err)
	}
	if !called {
		t.Fatal("the test hook did not run")
	}
	if names := keysNames(t, dir); len(names) != 0 {
		t.Errorf("keys has %v; want no file after the failure", names)
	}
	armed = false
	s1, err := loadWithin(t, root, nil, testOrigin, false, 0)
	must(t, err)
	s2, err := loadWithin(t, root, nil, testOrigin, true, 1)
	must(t, err)
	if s1.KeyHash() != s2.KeyHash() {
		t.Error("the reload loaded another key")
	}
}

// T-S-13: temporary files that a crash left do not stop the first start. A
// symlink at a temporary name does not lead the write to its target. A start
// that succeeds leaves no temporary file.
func TestTS13_LeftoverTemporaryFiles(t *testing.T) {
	root, dir := firstStartKeysDir(t)
	other := filepath.Join(dir, "other")
	must(t, os.WriteFile(other, []byte("other"), 0o600))
	leftover := filepath.Join(dir, keyName+".tmp")
	must(t, os.WriteFile(leftover, []byte(newKeyText(t, testOrigin)), 0o644))
	mustSymlink(t, "../other", filepath.Join(dir, vkeyName+".tmp"))
	_, err := loadWithin(t, root, nil, testOrigin, false, 0)
	must(t, err)
	if b, _ := os.ReadFile(other); string(b) != "other" {
		t.Errorf("the target of the symlink changed to %q", b)
	}
	if names := keysNames(t, dir); len(names) != 2 {
		t.Errorf("keys has %v; want the key and the public key only", names)
	}
	// A crash after the link leaves a copy by a good key. A start removes it.
	must(t, os.WriteFile(leftover, []byte("copy"), 0o600))
	_, err = loadWithin(t, root, nil, testOrigin, true, 1)
	must(t, err)
	if names := keysNames(t, dir); len(names) != 2 {
		t.Errorf("keys has %v after a load; want no temporary file", names)
	}
}

// T-S-13: a failed write of the public key on the load path gives a warning
// with the checkpoint prefix. The start succeeds.
func TestTS13_VkeyWriteWarning(t *testing.T) {
	root, dir, _ := firstStart(t)
	must(t, os.Remove(filepath.Join(dir, vkeyName)))
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, _ string) error {
		if step == "link" {
			return errors.New("injected failure")
		}
		return nil
	}})
	log, buf := testLogger()
	if _, err := loadWithin(t, root, log, testOrigin, true, 1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "level=WARN msg=\"checkpoint public key file cannot be written\"\n") {
		t.Errorf("the log has no exact warning: %s", buf)
	}
	if names := keysNames(t, dir); len(names) != 1 {
		t.Errorf("keys has %v; want the key file only", names)
	}
}

// T-S-13: the key is missing and the state directory may show an earlier key.
// A sign is a signer state or a spool entry. It is also a checkpoint row. Or
// it is an event row with a leaf index, a store entry that did not open, or
// leaves. Then the function returns an error. It makes no file.
func TestTS13_MissingKeyNoNewKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state bool
		size  uint64
	}{{"signer state", true, 0}, {"tree size", false, 7}} {
		t.Run(tc.name, func(t *testing.T) {
			root, dir := newState(t)
			s, err := LoadOrCreateSigner(root, nil, testOrigin, tc.state, tc.size)
			if err == nil || s != nil {
				t.Fatalf("got signer %v, error %v; want an error", s, err)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("the state directory has %d entries; want none", len(entries))
			}
			if _, err := root.Stat(keysDir); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("keys directory: %v; want not exist", err)
			}
		})
	}
}

// T-S-13: the log of the first start and of the load path, and every error
// of the key rules, have no key text, no base64 key, and no seed.
func TestTS13_NoKeyOutput(t *testing.T) {
	root, dir := newState(t)
	log, buf := testLogger()
	_, err := LoadOrCreateSigner(root, log, testOrigin, false, 0)
	must(t, err)
	b, err := os.ReadFile(filepath.Join(dir, keyName))
	must(t, err)
	text := string(b)
	secrets := secretsOf(text)
	if len(secrets) != 3 {
		t.Fatalf("got %d secret forms; want 3", len(secrets))
	}
	_, err = LoadOrCreateSigner(root, log, testOrigin, true, 1)
	must(t, err)
	var errs []error
	for _, mode := range []os.FileMode{0o640, 0o604, 0o400} {
		putKey(t, dir, text, mode)
		_, err := LoadOrCreateSigner(root, log, testOrigin, true, 1)
		errs = append(errs, err)
	}
	putKey(t, dir, text, 0o600)
	_, err = LoadOrCreateSigner(root, log, "another/origin", true, 1) // wrong name
	errs = append(errs, err)
	t.Run("wrong owner", func(t *testing.T) {
		safefiletest.Set(t, safefiletest.Hooks{OtherOwner: otherOwner(t, filepath.Join(dir, keyName))})
		_, err := LoadOrCreateSigner(root, log, testOrigin, true, 1)
		errs = append(errs, err)
	})

	// The public key file has hostile content: the private key text.
	must(t, os.Remove(filepath.Join(dir, vkeyName)))
	must(t, os.WriteFile(filepath.Join(dir, vkeyName), []byte(text), 0o600))
	_, err = LoadOrCreateSigner(root, log, testOrigin, true, 1)
	must(t, err)

	if buf.Len() == 0 {
		t.Fatal("no log output to check")
	}
	assertNoSecret(t, "log", buf.String(), secrets)
	for i, err := range errs {
		if err == nil {
			t.Fatalf("error %d is nil", i)
		}
		assertNoSecret(t, "error", err.Error(), secrets)
	}
}

// firstStart makes a key and returns the root, the state directory, and the key text.
func firstStart(t *testing.T) (*os.Root, string, string) {
	t.Helper()
	root, dir := newState(t)
	_, err := LoadOrCreateSigner(root, nil, testOrigin, false, 0)
	must(t, err)
	text, err := os.ReadFile(filepath.Join(dir, keyName))
	must(t, err)
	return root, dir, string(text)
}

// firstStartKeysDir returns a state directory that has an empty keys directory.
func firstStartKeysDir(t *testing.T) (*os.Root, string) {
	t.Helper()
	root, dir := newState(t)
	must(t, os.Mkdir(filepath.Join(dir, keysDir), 0o700))
	return root, dir
}

// vkeyOf returns the value of the vkey attribute of the log.
func vkeyOf(t *testing.T, log string) string {
	t.Helper()
	_, rest, ok := strings.Cut(log, "vkey=")
	if !ok {
		t.Fatal("the log has no public key")
	}
	if i := strings.IndexAny(rest, " \n"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// T-S-13: a public key file that is a symlink to the key file, or a copy of it,
// does not put the key text in the log. The load path logs the derived text
// and a fixed warning.
func TestTS13_VkeyIsKeyFile(t *testing.T) {
	for _, kind := range []string{"symlink", "copy"} {
		t.Run(kind, func(t *testing.T) {
			root, dir, text := firstStart(t)
			vpath := filepath.Join(dir, vkeyName)
			must(t, os.Remove(vpath))
			if kind == "symlink" {
				mustSymlink(t, "checkpoint.key", vpath)
			} else {
				must(t, os.WriteFile(vpath, []byte(text), 0o600))
			}
			log, buf := testLogger()
			s, err := loadWithin(t, root, log, testOrigin, true, 1)
			must(t, err)
			assertNoSecret(t, "log", buf.String(), secretsOf(text))
			if !strings.Contains(buf.String(), "checkpoint public key file ") {
				t.Error("the log has no warning about the public key file")
			}
			v, err := note.NewVerifier(vkeyOf(t, buf.String()))
			if err != nil || v.Name() != testOrigin || v.KeyHash() != s.KeyHash() {
				t.Errorf("the logged public key does not match the signer: %v", err)
			}
		})
	}
}

// T-S-13: on the first start, a symlink at the public key path gives an error.
// The write does not follow the symlink, the target does not change, and the
// function makes no key file.
func TestTS13_VkeySymlinkAtFirstStart(t *testing.T) {
	root, dir := firstStartKeysDir(t)
	target := filepath.Join(dir, "other-state")
	must(t, os.WriteFile(target, []byte("state"), 0o600))
	mustSymlink(t, "../other-state", filepath.Join(dir, vkeyName))
	s, err := loadWithin(t, root, nil, testOrigin, false, 0)
	if err == nil || s != nil || !strings.Contains(err.Error(), "public key file must not exist") {
		t.Fatalf("got signer %v, error %v; want the rule error", s, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "state" {
		t.Errorf("the target of the symlink changed to %q", b)
	}
	if _, err := os.Lstat(filepath.Join(dir, keyName)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("key file: %v; want not exist", err)
	}
}

// T-S-13: the load reads a public key file of maxKeySize bytes. It cannot check
// one of maxKeySize + 1 bytes and goes on with a warning.
func TestTS13_VkeySizeLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		pad  int
		warn bool
	}{{"at the limit", 0, false}, {"above the limit", 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			root, dir, _ := firstStart(t)
			vpath := filepath.Join(dir, vkeyName)
			vkey, err := os.ReadFile(vpath)
			must(t, err)
			text := strings.TrimSpace(string(vkey))
			must(t, os.WriteFile(vpath, []byte(text+strings.Repeat("\n", maxKeySize+tc.pad-len(text))), 0o600))
			log, buf := testLogger()
			if _, err := loadWithin(t, root, log, testOrigin, true, 1); err != nil {
				t.Fatalf("load: %v", err)
			}
			if warned := strings.Contains(buf.String(), "public key file cannot be checked"); warned != tc.warn || strings.Contains(buf.String(), "level=WARN") != tc.warn {
				t.Errorf("warning %v, want %v; log %s", warned, tc.warn, buf)
			}
		})
	}
}

// T-S-13: a FIFO at the public key path does not block the load path, and the
// first start refuses it.
func TestTS13_VkeyFifo(t *testing.T) {
	root, dir, _ := firstStart(t)
	vpath := filepath.Join(dir, vkeyName)
	must(t, os.Remove(vpath))
	mustFifo(t, vpath)
	log, buf := testLogger()
	if _, err := loadWithin(t, root, log, testOrigin, true, 1); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !strings.Contains(buf.String(), "checkpoint public key file cannot be checked; the log has the correct key") {
		t.Errorf("the log has no warning: %s", buf)
	}
	root2, dir2 := firstStartKeysDir(t)
	mustFifo(t, filepath.Join(dir2, vkeyName))
	if _, err := loadWithin(t, root2, nil, testOrigin, false, 0); err == nil {
		t.Error("first start with a FIFO at the public key path: want an error")
	}
}

// T-S-13: a symlink to another valid key file that replaces the key between
// the Lstat and the open gives an error. os.Root follows the relative symlink.
func TestTS13_SwapAfterLstat(t *testing.T) {
	root, dir, _ := firstStart(t)
	other := filepath.Join(dir, keysDir, "other.key")
	must(t, os.WriteFile(other, []byte(newKeyText(t, testOrigin)), 0o600))
	must(t, os.Chmod(other, 0o600))
	called := false
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(name string) {
		if name == keyFile {
			called = true
			must(t, os.Remove(filepath.Join(dir, keyName)))
			mustSymlink(t, "other.key", filepath.Join(dir, keyName))
		}
	}})
	s, err := loadWithin(t, root, nil, testOrigin, true, 1)
	if !called {
		t.Fatal("the test hook did not run")
	}
	if err == nil || s != nil || !strings.Contains(err.Error(), keyName) || !strings.Contains(err.Error(), "changed between the check and the read") {
		t.Fatalf("got signer %v, error %v; want the rule error", s, err)
	}
}

// T-S-13: a public key file with other text gives one fixed warning and no
// file bytes in the log. The start succeeds.
func TestTS13_VkeyDiffers(t *testing.T) {
	root, dir, _ := firstStart(t)
	must(t, os.Remove(filepath.Join(dir, vkeyName)))
	must(t, os.WriteFile(filepath.Join(dir, vkeyName), []byte("other-text-marker"), 0o600))
	log, buf := testLogger()
	if _, err := loadWithin(t, root, log, testOrigin, true, 1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "checkpoint public key file differs from the key; the log has the correct key") {
		t.Errorf("the log has no warning: %s", buf)
	}
	if strings.Contains(buf.String(), "other-text-marker") {
		t.Error("the log has bytes of the public key file")
	}
}

// T-S-13: the load path makes a missing public key file again, with mode 0600.
func TestTS13_MissingVkeyIsWrittenOnLoad(t *testing.T) {
	root, dir, _ := firstStart(t)
	vpath := filepath.Join(dir, vkeyName)
	want, err := os.ReadFile(vpath)
	must(t, err)
	must(t, os.Remove(vpath))
	_, err = LoadOrCreateSigner(root, nil, testOrigin, true, 1)
	must(t, err)
	got, err := os.ReadFile(vpath)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("public key file %q, error %v; want %q", got, err, want)
	}
	if fi, err := os.Stat(vpath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("public key file mode, error %v; want 0600", err)
	}
}

// T-S-13: the load path syncs the temporary file of the public key. Then it
// syncs the keys directory, which holds both key files by their final names.
func TestTS13_VkeyRewriteSyncsTheKeysDirectory(t *testing.T) {
	root, dir, _ := firstStart(t)
	must(t, os.Remove(filepath.Join(dir, vkeyName)))
	var atFile []syncedText
	var dirs []string
	var names [][]string
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		switch step {
		case "sync":
			atFile = append(atFile, textAt(t, stepPath(dir, name)))
		case "dirsync":
			// The write runs in the keys directory, so its name is ".".
			dirs = append(dirs, name)
			names = append(names, namesIn(t, filepath.Join(dir, keysDir)))
		}
		return nil
	}})
	_, err := LoadOrCreateSigner(root, nil, testOrigin, true, 1)
	must(t, err)
	if len(atFile) != 1 || filepath.Base(atFile[0].path) != vkeyFile+".tmp" {
		t.Fatalf("file syncs %+v, want one of the public key temporary file", atFile)
	}
	atFile[0].check(t)
	if !slices.Equal(dirs, []string{"."}) {
		t.Fatalf("directory syncs of %q, want one of the keys directory", dirs)
	}
	if want := []string{keyFile, vkeyFile}; !slices.Equal(names[0], want) {
		t.Errorf("names at the directory sync %q, want %q", names[0], want)
	}
}

// T-S-13: deriveVkey refuses a key text and an origin that loadSigner never
// passes to it, and it does not panic.
func TestTS13_DeriveVkeyRefusals(t *testing.T) {
	skey := newKeyText(t, testOrigin)
	signer, err := note.NewSigner(skey)
	must(t, err)
	vkey, err := deriveVkey(skey, testOrigin, signer)
	must(t, err)
	if _, err := note.NewVerifier(vkey); err != nil {
		t.Fatalf("the public key %q is not accepted: %v", vkey, err)
	}
	// The same seed with another algorithm byte gives the same public key and
	// key hash. Only the algorithm check refuses it.
	parts := strings.SplitN(skey, "+", 5)
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	must(t, err)
	raw[0] = 2
	parts[4] = base64.StdEncoding.EncodeToString(raw)
	for _, c := range []struct{ name, skey, origin string }{
		{"origin that note refuses", skey, "a b"},
		{"key of 3 bytes", "PRIVATE+KEY+" + testOrigin + "+00000000+AQAA", testOrigin},
		{"algorithm byte 2", strings.Join(parts, "+"), testOrigin},
	} {
		if got, err := deriveVkey(c.skey, c.origin, signer); err == nil || got != "" {
			t.Errorf("%s: public key %q, error %v; want an error", c.name, got, err)
		}
	}
}

// T-S-13: os.Root.OpenFile follows a relative symlink that stays inside the
// root, so the key load compares the file before and after the open. With
// O_NONBLOCK, the open of a FIFO returns and the file is not a regular file.
func TestTS13_RootOpenFileFlags(t *testing.T) {
	root, dir := newState(t)
	must(t, os.WriteFile(filepath.Join(dir, "target"), []byte("x"), 0o600))
	mustSymlink(t, "target", filepath.Join(dir, "link"))
	f, err := root.OpenFile("link", readFlags, 0)
	if err != nil {
		t.Fatalf("open of an in-root symlink: %v; want success", err)
	}
	if b, _ := io.ReadAll(f); string(b) != "x" {
		t.Errorf("read %q through the symlink; want the target text", b)
	}
	f.Close()
	mustFifo(t, filepath.Join(dir, "fifo"))
	type result struct {
		f   *os.File
		err error
	}
	done := make(chan result, 1)
	go func() {
		f, err := root.OpenFile("fifo", readFlags, 0)
		done <- result{f, err}
	}()
	select {
	case r := <-done:
		if r.err == nil {
			defer r.f.Close()
			if fi, err := r.f.Stat(); err != nil || fi.Mode().IsRegular() {
				t.Errorf("a FIFO must not look like a regular file: %v, %v", fi, err)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the open of a FIFO blocks")
	}
}

// putVKey writes the public key file below dir with the text.
func putVKey(t *testing.T, dir, text string) {
	t.Helper()
	p := filepath.Join(dir, vkeyName)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// listTree returns the name, the size and the mode of each entry below dir.
func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("%s %d %v", p, fi.Size(), fi.Mode()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// genVKey returns the public key text of a new key with the given name.
func genVKey(t *testing.T, name string) string {
	t.Helper()
	_, v, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestTS39_ReadKeyParts checks the result for each part: the derived public
// key, the public key file, or nothing. It also checks that no file changes.
// The requirement is SEC-46.
func TestTS39_ReadKeyParts(t *testing.T) {
	skey, vkey, err := note.GenerateKey(rand.Reader, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	_, ovkey, err := note.GenerateKey(rand.Reader, "other/origin")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("no keys directory", func(t *testing.T) {
		root, _ := newState(t)
		k, v, err := ReadKeyParts(root)
		if err != nil || k.Present || v.Present {
			t.Errorf("got %+v, %+v, %v; want two absent parts", k, v, err)
		}
	})
	t.Run("key only gives the derived text", func(t *testing.T) {
		root, dir := newState(t)
		putKey(t, dir, skey, 0o600)
		k, v, err := ReadKeyParts(root)
		want := KeyPart{true, testOrigin, signer.KeyHash(), vkey}
		if err != nil || k != want || v.Present {
			t.Errorf("got %+v, %+v, %v; want %+v and an absent vkey", k, v, err, want)
		}
	})
	t.Run("vkey only gives the file text", func(t *testing.T) {
		root, dir := newState(t)
		putVKey(t, dir, ovkey+"\n")
		k, v, err := ReadKeyParts(root)
		ver, _ := note.NewVerifier(ovkey)
		want := KeyPart{true, "other/origin", ver.KeyHash(), ovkey}
		if err != nil || k.Present || v != want {
			t.Errorf("got %+v, %+v, %v; want an absent key and %+v", k, v, err, want)
		}
	})
	t.Run("both parts stay apart", func(t *testing.T) {
		root, dir := newState(t)
		putKey(t, dir, skey, 0o600)
		putVKey(t, dir, ovkey)
		k, v, err := ReadKeyParts(root)
		if err != nil || k.VKey != vkey || v.VKey != ovkey {
			t.Errorf("got %+v, %+v, %v; want the derived and the file text apart", k, v, err)
		}
	})
	t.Run("vkey name with the bytes 0x21 and 0x7e is read", func(t *testing.T) {
		root, dir := newState(t)
		text := genVKey(t, "a!b~c")
		putVKey(t, dir, text+"\n")
		k, v, err := ReadKeyParts(root)
		if err != nil || k.Present || !v.Present || v.VKey != text {
			t.Errorf("got %+v, %+v, %v; want an absent key and the text %q", k, v, err, text)
		}
	})
	t.Run("a bad part is an error with no secret", func(t *testing.T) {
		rows := map[string]func(dir string){
			"key mode 0644":  func(dir string) { putKey(t, dir, skey, 0o644) },
			"key bad text":   func(dir string) { putKey(t, dir, "not a key\n", 0o600) },
			"key bad base64": func(dir string) { putKey(t, dir, "PRIVATE+KEY+a+00000000+@@@@\n", 0o600) },
			"vkey bad text":  func(dir string) { putVKey(t, dir, "not a key\n") },
			"vkey too large": func(dir string) { putVKey(t, dir, strings.Repeat("a", maxKeySize+1)) },
			"vkey LF inside": func(dir string) { putVKey(t, dir, vkey[:len(vkey)-8]+"\n"+vkey[len(vkey)-8:]+"\n") },
			"vkey CR inside": func(dir string) { putVKey(t, dir, vkey[:len(vkey)-8]+"\r"+vkey[len(vkey)-8:]+"\n") },
			"vkey space inside, the note parser refuses it": func(dir string) {
				putVKey(t, dir, vkey[:len(vkey)-8]+" "+vkey[len(vkey)-8:]+"\n")
			},
			"vkey DEL in the name": func(dir string) { putVKey(t, dir, genVKey(t, "a\x7fb")+"\n") },
			"vkey non-ASCII name":  func(dir string) { putVKey(t, dir, genVKey(t, "té")+"\n") },
			"key is a symlink": func(dir string) {
				putKey(t, dir, skey, 0o600)
				p := filepath.Join(dir, keyName)
				if err := os.Rename(p, p+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("checkpoint.key.real", p); err != nil {
					t.Fatal(err)
				}
			},
		}
		for name, set := range rows {
			t.Run(name, func(t *testing.T) {
				root, dir := newState(t)
				set(dir)
				_, _, err := ReadKeyParts(root)
				if err == nil {
					t.Fatal("no error")
				}
				for _, s := range append(secretsOf(skey), dir) {
					if strings.Contains(err.Error(), s) {
						t.Errorf("the error %q holds %q", err, s)
					}
				}
			})
		}
	})
	t.Run("keys is a symlink", func(t *testing.T) {
		root, dir := newState(t)
		putKey(t, dir, skey, 0o600)
		if err := os.Rename(filepath.Join(dir, keysDir), filepath.Join(dir, "real")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real", filepath.Join(dir, keysDir)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ReadKeyParts(root); err == nil {
			t.Error("no error for a symlink at keys")
		}
	})
	t.Run("no change on disk", func(t *testing.T) {
		root, dir := newState(t)
		putKey(t, dir, skey, 0o600)
		for _, n := range []string{keyName + ".tmp", vkeyName + ".tmp"} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		before := listTree(t, dir)
		if _, _, err := ReadKeyParts(root); err != nil {
			t.Fatal(err)
		}
		if after := listTree(t, dir); !slices.Equal(before, after) {
			t.Errorf("the tree changed:\nbefore %q\nafter  %q", before, after)
		}
	})
}
