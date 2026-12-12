package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

// rkey is a test key with its private part.
type rkey struct {
	id   string
	priv ed25519.PrivateKey
	pub  [32]byte
}

func newKey(seed byte, id string) rkey {
	priv, tk := testKey(seed, id)
	return rkey{id, priv, tk.PublicKey}
}

// keys gives the two keys of the compiled set, k1 and k2.
func (e *env) keys() [2]rkey {
	return [2]rkey{{"k1", e.priv, e.trust[0].PublicKey}, {"k2", e.priv2, e.trust[1].PublicKey}}
}

// transition makes the archive of a transition bundle in which key to replaces
// key from. repl is pairs of old and new manifest text.
func transition(from, to rkey, version string, repl ...string) []byte {
	return build(transitionEnt(from, to, version, repl...))
}

func transitionEnt(from, to rkey, version string, repl ...string) ent {
	rotation := q(to.id) + `,"rotation":` + rot(from.id, base64.StdEncoding.EncodeToString(to.pub[:]))
	return ent{name: "manifest.json", data: []byte(mf(version, append([]string{`"k1"`, rotation}, repl...)...))}
}

// lineOf makes the signature line of key k over the archive.
func lineOf(k rkey, arch []byte) string { return sigRow(k.id, ed25519.Sign(k.priv, SigMessage(arch))) }

// put writes the archive and a signature file of these lines at the path.
func (e *env) put(arch []byte, lines ...string) {
	e.t.Helper()
	e.write("bundle/current.cbnd", arch)
	e.write("bundle/current.sig", []byte(strings.Join(lines, "")))
}

// putBy writes a bundle of this version that one key signs.
func (e *env) putBy(k rkey, version string) {
	e.t.Helper()
	arch := build(ent{name: "manifest.json", data: []byte(mf(version, `"k1"`, q(k.id)))})
	e.put(arch, lineOf(k, arch))
}

// putBoth writes a transition bundle that both keys sign.
func (e *env) putBoth(from, to rkey, version string, repl ...string) []byte {
	e.t.Helper()
	arch := transition(from, to, version, repl...)
	e.put(arch, lineOf(from, arch), lineOf(to, arch))
	return arch
}

// rotates writes a transition bundle that both keys sign, and loads it.
func (e *env) rotates(from, to rkey, version string) *Bundle {
	e.t.Helper()
	e.putBoth(from, to, version)
	b, err := e.l.Load(false)
	must(e.t, err)
	return b
}

// fault loads, expects a state fault, and expects a loader that is not healthy.
func (e *env) fault(l *Loader, start bool) {
	e.t.Helper()
	if e.rejects(l, start, ErrStateFault); l.Healthy() {
		e.t.Error("healthy")
	}
}

// record writes transition record n with these signature lines.
func (e *env) record(n int, arch []byte, lines ...string) {
	e.t.Helper()
	e.write("bundle/"+recordName(n, "cbnd"), arch)
	e.write("bundle/"+recordName(n, "sig"), []byte(strings.Join(lines, "")))
}

// read gives the bytes of a file of the bundle directory.
func (e *env) read(name string) []byte {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.state, "bundle", name))
	must(e.t, err)
	return b
}

// absent expects that the files of record n do not exist.
func (e *env) absent(n int) {
	e.t.Helper()
	for _, ext := range []string{"cbnd", "sig"} {
		if _, err := os.Lstat(filepath.Join(e.state, "bundle", recordName(n, ext))); err == nil {
			e.t.Errorf("record %d exists", n)
		}
	}
}

// T-S-20, SEC-24: a transition bundle with both lines loads and writes its
// record. Then the old key is not trusted, also after a restart. The new key
// is trusted. The transition bundle loads again and writes no second record.
func TestTS20RotationAccepted(t *testing.T) {
	e := running(t)
	k1, k3 := e.keys()[0], newKey(3, "k3")
	// The pad makes the archive larger than the cap of a signature file.
	pad := make([]byte, 5000)
	rand.NewChaCha8([32]byte{1}).Read(pad)
	arch := build(transitionEnt(k1, k3, ver(3)), ent{name: "traps/pad", data: pad})
	e.put(arch, lineOf(k1, arch), lineOf(k3, arch))
	sig := e.read("current.sig")
	b, err := e.l.Load(false)
	must(t, err)
	if b.Manifest().Rotation == nil || b.Class() != ClassProprietary ||
		!bytes.Equal(e.read("rotation-1.cbnd"), arch) || !bytes.Equal(e.read("rotation-1.sig"), sig) || !e.l.Healthy() {
		t.Errorf("bundle %+v, or not healthy", b.Manifest())
	}
	e.putBy(k1, ver(4))
	e.rejects(e.l, false, ErrBadSig)
	l2 := e.loader("bundle/current.cbnd")
	e.rejects(l2, false, ErrBadSig)
	e.put(arch, lineOf(k1, arch), lineOf(k3, arch))
	if b2, err := l2.Load(true); err != nil || b2.SHA256() != b.SHA256() || !l2.Healthy() {
		t.Fatalf("again: %v, %v", b2, err)
	}
	e.absent(2)
	e.putBy(k3, ver(4))
	if _, err := l2.Load(false); err != nil || !l2.Healthy() {
		t.Fatalf("new key: %v", err)
	}
	e.putBy(k1, ver(5))
	e.rejects(l2, false, ErrBadSig)
}

// T-S-20: the new key has the class of the old key. A transition from the
// reference key after a proprietary bundle is a rollback. After a restart, a
// bundle of the new key has class reference.
func TestTS20RotationKeepsClass(t *testing.T) {
	e := running(t)
	k2, k3 := e.keys()[1], newKey(3, "k3")
	e.putBoth(k2, k3, ver(3))
	e.rejects(e.l, false, ErrRollback)
	e = newEnv(t)
	b := e.rotates(k2, k3, ver(1))
	st, err := readState(mustRoot(t, e))
	if b.Class() != ClassReference || err != nil || st.Class != ClassReference {
		t.Errorf("class %v, state %+v, %v", b.Class(), st, err)
	}
	e.putBy(k3, ver(2))
	if b, err := e.loader("bundle/current.cbnd").Load(false); err != nil || b.Class() != ClassReference {
		t.Errorf("after restart: %v, %v", b, err)
	}
}

// mustRoot opens the bundle directory of the env.
func mustRoot(t *testing.T, e *env) *os.Root {
	t.Helper()
	d, err := e.root.OpenRoot("bundle")
	must(t, err)
	t.Cleanup(func() { d.Close() })
	return d
}

// T-S-20: the loader refuses a transition bundle without a valid line of the
// old key or of the new key. It also refuses a key ID that is the old key ID.
// It refuses a key ID in the trust set and an old key that is not in the set.
func TestTS20RotationRefused(t *testing.T) {
	cases := []struct {
		name string
		do   func(e *env, k1, k2, k3 rkey)
	}{
		{"old key line only", func(e *env, k1, _, k3 rkey) { a := transition(k1, k3, ver(3)); e.put(a, lineOf(k1, a)) }},
		{"new key line only", func(e *env, k1, _, k3 rkey) { a := transition(k1, k3, ver(3)); e.put(a, lineOf(k3, a)) }},
		{"other trusted key in place of the old key", func(e *env, k1, k2, k3 rkey) { a := transition(k1, k3, ver(3)); e.put(a, lineOf(k2, a), lineOf(k3, a)) }},
		{"new key line of another key", func(e *env, k1, k2, k3 rkey) {
			a := transition(k1, k3, ver(3))
			e.put(a, lineOf(k1, a), lineOf(rkey{"k3", k2.priv, k3.pub}, a))
		}},
		{"from equals key_id", func(e *env, k1, _, _ rkey) { a := transition(k1, k1, ver(3)); e.put(a, lineOf(k1, a)) }},
		{"key_id in the trust set", func(e *env, k1, k2, _ rkey) { e.putBoth(k1, k2, ver(3)) }},
		{"from not in the trust set", func(e *env, k1, _, k3 rkey) {
			a := transition(newKey(9, "k9"), k3, ver(3))
			e.put(a, lineOf(k1, a), lineOf(k3, a))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := running(t)
			k := e.keys()
			c.do(e, k[0], k[1], newKey(3, "k3"))
			e.rejects(e.l, false, ErrBadSig)
		})
	}
}

// forged gives the archive of a transition bundle from k1 to the new key. The
// key is of small order. It also gives a line of that key that verifies. The
// line has R as the base point and S as 1. It verifies for some archives, so
// forged changes the version until it does.
func forged(t *testing.T, k1 rkey, key [32]byte) (arch, sig []byte) {
	t.Helper()
	sig = append([]byte{0x58}, bytes.Repeat([]byte{0x66}, 31)...)
	sig = append(sig, 1)
	sig = append(sig, make([]byte, 31)...)
	for n := 3; n < 3+256; n++ {
		if a := transition(k1, rkey{id: "k3", pub: key}, ver(n)); ed25519.Verify(key[:], SigMessage(a), sig) {
			return a, sig
		}
	}
	t.Fatal("no archive of 256 verifies with the forged line")
	return nil, nil
}

// T-S-20, SEC-24: a small-order key as the new key of a transition bundle is
// refused. This holds also when the line of that key verifies. The old key
// signs. No record is written.
func TestTS20SmallOrderRotationKey(t *testing.T) {
	for _, key := range smallOrderKeys(t) {
		t.Run(fmt.Sprintf("%x", key[:2]), func(t *testing.T) {
			e := running(t)
			k1 := e.keys()[0]
			arch, sig := forged(t, k1, key)
			e.put(arch, lineOf(k1, arch), sigRow("k3", sig))
			e.rejects(e.l, false, ErrBadSig)
			e.absent(1)
		})
	}
}

// T-S-20, SEC-24: a stored transition record with a small-order new key gives
// a state fault at the next start. This holds also when the line of that key
// verifies. The loader is not healthy.
func TestTS20SmallOrderRecord(t *testing.T) {
	for _, key := range smallOrderKeys(t) {
		t.Run(fmt.Sprintf("%x", key[:2]), func(t *testing.T) {
			e := running(t)
			k1 := e.keys()[0]
			arch, sig := forged(t, k1, key)
			e.record(1, arch, lineOf(k1, arch), sigRow("k3", sig))
			e.fault(e.loader("bundle/current.cbnd"), true)
		})
	}
}

// T-S-20: the rotation checks come before the engine and rollback checks.
// A bundle with both lines gets the engine or version error only after it
// passes the rotation checks. Nothing is written.
func TestTS20RotationCheckOrder(t *testing.T) {
	for _, c := range []struct {
		name    string
		version string
		repl    []string
		both    bool
		want    error
	}{
		{"no old key line, lower version", ver(1), nil, false, ErrBadSig},
		{"no old key line, min_engine", ver(3), engineRepl, false, ErrBadSig},
		{"both lines, lower version", ver(1), nil, true, ErrRollback},
		{"both lines, min_engine", ver(3), engineRepl, true, ErrMinEngine},
		{"both lines, expired", ver(3), expiredRepl, true, ErrExpired},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := running(t)
			k := e.keys()
			k3 := newKey(3, "k3")
			arch := transition(k[0], k3, c.version, c.repl...)
			// The line of k2 is valid but it is not the line of the old key.
			old := lineOf(k[1], arch)
			if c.both {
				old = lineOf(k[0], arch)
			}
			e.put(arch, old, lineOf(k3, arch))
			e.rejects(e.l, false, c.want)
		})
	}
	t.Run("template_parse", func(t *testing.T) {
		e := running(t)
		e.l.template = stubParse
		e.putBoth(e.keys()[0], newKey(3, "k3"), ver(3))
		e.rejects(e.l, false, ErrTemplateParse)
	})
}

// T-S-20: the loader accepts eight transitions and refuses the ninth, with no
// write. After a restart, it applies the records in order. It trusts the key of
// the last record and does not trust the first key.
func TestTS20NinthTransition(t *testing.T) {
	e := running(t)
	cur := e.keys()[0]
	for i := 1; i <= 8; i++ {
		next := newKey(byte(10+i), fmt.Sprintf("r%d", i))
		e.rotates(cur, next, ver(2+i))
		cur = next
	}
	e.absent(9)
	e.putBoth(cur, newKey(30, "r9"), ver(11))
	e.rejects(e.l, false, ErrBadSig)
	l2 := e.loader("bundle/current.cbnd")
	e.putBy(cur, ver(11))
	if _, err := l2.Load(false); err != nil {
		t.Fatalf("last key: %v", err)
	}
	e.putBy(e.keys()[0], ver(12))
	e.rejects(l2, false, ErrBadSig)
	e.putBy(rkey{"r7", newKey(17, "r7").priv, [32]byte{}}, ver(12))
	e.rejects(l2, false, ErrBadSig)
}

// T-S-20: a failed write of a record or of the version state gives a state
// fault. No record stays. The loader keeps the old key, also after a restart.
func TestTS20RotationWriteFails(t *testing.T) {
	for _, name := range []string{"rotation-1.cbnd", "rotation-1.sig", StateName} {
		t.Run(name, func(t *testing.T) {
			e := running(t)
			k1, k3 := e.keys()[0], newKey(3, "k3")
			e.putBoth(k1, k3, ver(3))
			blocker := filepath.Join(e.state, "bundle", name+".tmp")
			must(t, os.MkdirAll(filepath.Join(blocker, "x"), 0o700))
			st := mustRoot(t, e)
			before, err := readState(st)
			must(t, err)
			if _, err := e.l.Load(false); err != ErrStateFault {
				t.Fatalf("got %v", err)
			}
			if after, err := readState(st); err != nil || *after != *before {
				t.Errorf("state %+v, %v", after, err)
			}
			e.absent(1)
			must(t, os.RemoveAll(blocker))
			e.putBy(k1, ver(4))
			if _, err := e.l.Load(false); err != nil {
				t.Errorf("old key in memory: %v", err)
			}
			if _, err := e.loader("bundle/current.cbnd").Load(true); err != nil {
				t.Errorf("old key after a restart: %v", err)
			}
		})
	}
}

// T-S-20: a failed chain check after the write of a record removes the record
// and gives a state fault. The fault stays: Healthy is false and a later load
// gives a state fault.
func TestTS20RotationRecordCheckFails(t *testing.T) {
	e := running(t)
	k1, k3 := e.keys()[0], newKey(3, "k3")
	e.putBoth(k1, k3, ver(3))
	calls := 0
	e.l.decompress = func(b []byte) (*Archive, error) {
		if calls++; calls > 1 {
			return nil, ErrArchiveInvalid
		}
		return ReadArchive(b)
	}
	if _, err := e.l.Load(false); err != ErrStateFault {
		t.Fatalf("got %v", err)
	}
	e.absent(1)
	e.fault(e.l, false)
}

// T-S-20: a forged record gives a state fault at the next start. It holds the
// installed normal bundle and a line of another key. The loader is not healthy.
func TestTS20RotationForgedRecord(t *testing.T) {
	e := running(t)
	kx := newKey(9, "kx")
	arch := e.read("current.cbnd")
	e.record(1, arch, string(e.read("current.sig"))+lineOf(kx, arch))
	l2 := e.loader("bundle/current.cbnd")
	e.fault(l2, true)
	e.putBy(kx, ver(3))
	e.rejects(l2, false, ErrStateFault)
}

// T-S-20: a record archive with no line of a key of the set gives a state fault
// before the decompress. The archive of one transition with the signature file
// of another gives a state fault.
func TestTS20RotationRecordSignatures(t *testing.T) {
	e := running(t)
	k1, k3, k4 := e.keys()[0], newKey(3, "k3"), newKey(4, "k4")
	arch := transition(k1, k3, ver(3))
	e.record(1, arch, lineOf(k3, arch))
	if n := e.rejects(e.loader("bundle/current.cbnd"), true, ErrStateFault); n != 0 {
		t.Errorf("%d decompress calls", n)
	}
	e = running(t)
	e.rotates(k1, k3, ver(3))
	e.rotates(k3, k4, ver(4))
	e.write("bundle/rotation-2.sig", e.read("rotation-1.sig"))
	e.rejects(e.loader("bundle/current.cbnd"), true, ErrStateFault)
}

// T-S-20: a record counts when its transition bundle is expired or needs a
// newer engine. After a restart, the new key loads and the old key does not.
func TestTS20RotationRecordHasNoBundleRules(t *testing.T) {
	for name, repl := range map[string][]string{"expired": expiredRepl, "min_engine": engineRepl} {
		t.Run(name, func(t *testing.T) {
			e := running(t)
			k1, k3 := e.keys()[0], newKey(3, "k3")
			arch := transition(k1, k3, ver(3), repl...)
			e.record(1, arch, lineOf(k1, arch), lineOf(k3, arch))
			e.putBy(k3, ver(4))
			l2 := e.loader("bundle/current.cbnd")
			if _, err := l2.Load(true); err != nil || !l2.Healthy() {
				t.Fatalf("new key: %v", err)
			}
			e.putBy(k1, ver(5))
			e.rejects(l2, false, ErrBadSig)
		})
	}
}

// T-S-20: the loader refuses a new key or key ID that is in the set.
// It also refuses one that an earlier record removed. A new transition bundle
// gives bad_sig. A record gives a state fault. A fresh row has no earlier
// record: k1 is the old key and is in the set.
func TestTS20RotationRetiredKeys(t *testing.T) {
	k1, k2 := newKey(1, "k1"), newKey(2, "k2")
	for _, c := range []struct {
		name  string
		to    rkey
		fresh bool
	}{
		{"old ID, old key", k1, false},
		{"old ID, other key", newKey(9, "k1"), false},
		{"new ID, removed key", rkey{"k5", k1.priv, k1.pub}, false},
		{"new ID, the old key", rkey{"k5", k1.priv, k1.pub}, true},
		{"new ID, a key of the set", rkey{"k5", k2.priv, k2.pub}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := running(t)
			from, to, n := newKey(3, "k3"), c.to, 2
			if c.fresh {
				from, n = k1, 1
			} else {
				e.rotates(k1, from, ver(3))
			}
			arch := e.putBoth(from, to, ver(4))
			e.rejects(e.l, false, ErrBadSig)
			e.record(n, arch, lineOf(from, arch), lineOf(to, arch))
			e.rejects(e.loader("bundle/current.cbnd"), true, ErrStateFault)
		})
	}
}

// T-S-20: a file or another entry at the name of record 9 gives a state
// fault. This holds when no bundle file exists.
func TestTS20RotationNinthEntry(t *testing.T) {
	for _, name := range []string{"rotation-9.cbnd", "rotation-9.sig"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.write("bundle/"+name, []byte("x"))
			e.fault(e.loader("bundle/current.cbnd"), true)
		})
	}
}

// T-S-20: a load that is not at start uses the trust set in memory and reads no
// record. A record that changes after a check gives a fault at the next start.
func TestTS20RotationChainInMemory(t *testing.T) {
	e := running(t)
	k3 := newKey(3, "k3")
	e.rotates(e.keys()[0], k3, ver(3))
	e.write("bundle/rotation-1.cbnd", []byte("changed"))
	e.putBy(k3, ver(4))
	if _, err := e.l.Load(false); err != nil || !e.l.Healthy() {
		t.Fatalf("load or healthy after the change: %v", err)
	}
	l2 := e.loader("bundle/current.cbnd")
	e.rejects(l2, true, ErrStateFault)
	e.rejects(l2, false, ErrStateFault)
}

// T-S-20: rotate refuses a new key ID that is in the trust set. This holds at
// index 0 and at index 1. The line of the new key verifies in each row.
func TestTS20RotateRefusesKeyIDInTrustSet(t *testing.T) {
	k1, k2, fresh := newKey(1, "k1"), newKey(2, "k2"), newKey(9, "k9")
	c := chain{trust: TrustSet{
		{KeyID: k1.id, PublicKey: k1.pub},
		{KeyID: k2.id, PublicKey: k2.pub},
	}}
	archive := []byte("archive")
	for _, id := range []string{"k1", "k2"} {
		m := &Manifest{KeyID: id, Rotation: &Rotation{From: "k2", Key: fresh.pub}}
		sig := []byte(lineOf(rkey{id: id, priv: fresh.priv}, archive))
		if _, _, ok := c.rotate(m, archive, sig, []string{"k2"}); ok {
			t.Errorf("rotate accepts the new key ID %s of the trust set", id)
		}
	}
}

// T-S-20: a bundle directory that does not exist is healthy, as at a first
// start. Another error at the open of the directory is not healthy. A path
// with a slash at index 0 has an empty directory part. The name check of the
// open refuses the empty name before any open.
func TestTS20HealthyWithoutBundleDirectory(t *testing.T) {
	e := newEnv(t)
	must(t, os.Symlink("keys", filepath.Join(e.state, "b1")))
	for path, want := range map[string]bool{"none/current.cbnd": true, "b1/current.cbnd": false, "/current.cbnd": false} {
		if got := e.loader(path).Healthy(); got != want {
			t.Errorf("%s: healthy %v; want %v", path, got, want)
		}
	}
}

// T-S-20: a record that changed, or that is not whole, gives a state fault. The
// load refuses, Healthy is false, also after a restart, and no file changes.
func TestTS20RotationRecordFaults(t *testing.T) {
	edit := func(name string, f func(b []byte) []byte) func(e *env) {
		return func(e *env) {
			p := filepath.Join(e.state, "bundle", name)
			b, err := os.ReadFile(p)
			must(e.t, err)
			c := f(append([]byte(nil), b...))
			if bytes.Equal(b, c) {
				e.t.Fatal("the file did not change")
			}
			must(e.t, os.WriteFile(p, c, 0o600))
		}
	}
	file := func(f func(p string) error, names ...string) func(e *env) {
		return func(e *env) {
			for _, n := range names {
				must(e.t, f(filepath.Join(e.state, "bundle", n)))
			}
		}
	}
	chmod := func(p string) error { return os.Chmod(p, 0o644) }
	link := func(p string) error { return os.Link(p, p+".link") }
	rename := func(p string) error { return os.Rename(p, strings.Replace(p, "rotation-1", "rotation-2", 1)) }
	// swap sets byte i to A or B, so the byte changes and stays valid base64.
	swap := func(b []byte, i int) []byte { b[i] = "AB"[b[i]&1]; return b }
	cases := []struct {
		name string
		do   func(e *env)
	}{
		{"archive byte", edit("rotation-1.cbnd", func(b []byte) []byte { return swap(b, len(b)/2) })},
		{"old key line byte", edit("rotation-1.sig", func(b []byte) []byte { return swap(b, 3+5) })},
		{"signed by another trusted key", func(e *env) {
			arch := e.read("rotation-1.cbnd")
			e.record(1, arch, lineOf(e.keys()[1], arch), lineOf(newKey(3, "k3"), arch))
		}},
		{"no rotation member", func(e *env) {
			arch := build(ent{name: "manifest.json", data: []byte(mf(ver(3)))})
			e.record(1, arch, lineOf(e.keys()[0], arch))
		}},
		{"no .sig", file(os.Remove, "rotation-1.sig")},
		{"gap", file(rename, "rotation-1.cbnd", "rotation-1.sig")},
		{"cbnd mode 0644", file(chmod, "rotation-1.cbnd")},
		{"sig mode 0644", file(chmod, "rotation-1.sig")},
		{"cbnd hard link", file(link, "rotation-1.cbnd")},
		{"sig hard link", file(link, "rotation-1.sig")},
		{"version state mode 0644", file(chmod, StateName)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := running(t)
			e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
			if !e.l.Healthy() {
				t.Fatal("not healthy before the change")
			}
			c.do(e)
			e.fault(e.loader("bundle/current.cbnd"), true)
		})
	}
}

// has tells if the bundle directory has an entry with this name.
func (e *env) has(name string) bool {
	_, err := os.Lstat(filepath.Join(e.state, "bundle", name))
	return err == nil
}

// noTemps expects that the bundle directory has no record temporary file.
func (e *env) noTemps() {
	e.t.Helper()
	left, err := filepath.Glob(filepath.Join(e.state, "bundle", "rotation-*.tmp"))
	if must(e.t, err); len(left) != 0 {
		e.t.Errorf("temporary files are left: %v", left)
	}
}

// chainSums reads the chain of the bundle directory and gives the number of
// records. It fails the test when the chain is not good.
func (e *env) chainSums() int {
	e.t.Helper()
	d, err := os.OpenRoot(filepath.Join(e.state, "bundle"))
	must(e.t, err)
	defer d.Close()
	c, err := readChain(d, e.trust, ReadArchive)
	must(e.t, err)
	return len(c.sums)
}

// copyRecordSig writes the signature file of record 1 as the file of record n.
func (e *env) copyRecordSig(n int) {
	e.t.Helper()
	e.write("bundle/"+recordName(n, "sig"), e.read(recordName(1, "sig")))
}

// snapDir copies each file of the directory, to restore it after a crash.
func snapDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	ents, err := os.ReadDir(dir)
	must(t, err)
	m := map[string][]byte{}
	for _, d := range ents {
		b, err := os.ReadFile(filepath.Join(dir, d.Name()))
		must(t, err)
		m[d.Name()] = b
	}
	return m
}

// restoreDir makes the directory hold the files of m and no other entry.
func restoreDir(t *testing.T, dir string, m map[string][]byte) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	must(t, err)
	for _, d := range ents {
		must(t, os.RemoveAll(filepath.Join(dir, d.Name())))
	}
	for n, b := range m {
		must(t, os.WriteFile(filepath.Join(dir, n), b, 0o600))
	}
}

// recordStop is a step of the record write that has a name for the Step hook.
type recordStop struct{ step, name string }

// recordStops are the steps of the write of record 1, in order. The hook gives
// the name of the temporary file, and for "dirsync" the name ".".
func recordStops() []recordStop {
	var stops []recordStop
	for _, name := range []string{"rotation-1.cbnd.tmp", "rotation-1.sig.tmp"} {
		for _, step := range []string{"remove", "create", "write", "sync", "close"} {
			stops = append(stops, recordStop{step, name})
		}
	}
	return append(stops, recordStop{"rename", "rotation-1.sig.tmp"}, recordStop{"rename", "rotation-1.cbnd.tmp"}, recordStop{"dirsync", "."})
}

// T-S-38, T-S-20: a crash at each step of the record write leaves a bundle
// directory that a start loads. The chain is good after the load. No
// temporary file of a record is left. The test restores the files as they were
// at the crash. The cleanup of a failed write does not run in a crash. After
// the restore, the test checks which final names of record 1 the crash leaves.
func TestTS38RecordWriteCrashSafe(t *testing.T) {
	for _, s := range recordStops() {
		t.Run(s.step+" "+s.name, func(t *testing.T) {
			e := running(t)
			e.putBoth(e.keys()[0], newKey(3, "k3"), ver(3))
			dir := filepath.Join(e.state, "bundle")
			var snap map[string][]byte
			state := e.read(StateName)
			setStep(t, func(step, name string) error {
				// The write of the version state syncs the directory too. It
				// comes after the record and changes the state file first.
				if step == s.step && name == s.name && snap == nil && bytes.Equal(e.read(StateName), state) {
					snap = snapDir(t, dir)
					return safefiletest.Crash
				}
				return nil
			})
			if b, err := e.l.Load(false); b != nil || err == nil || snap == nil {
				t.Fatalf("got %v, %v, crashed %v", b, err, snap != nil)
			}
			stepFn = nil
			restoreDir(t, dir, snap)
			// The hook runs before its step. So the signature file is there
			// only from the archive rename on, and the archive at the dirsync.
			dirsync := s.step == "dirsync"
			wantSig := dirsync || (s.step == "rename" && s.name == "rotation-1.cbnd.tmp")
			if e.has("rotation-1.sig") != wantSig || e.has("rotation-1.cbnd") != dirsync {
				t.Fatalf("after the crash: signature file %v, archive %v; want %v, %v",
					e.has("rotation-1.sig"), e.has("rotation-1.cbnd"), wantSig, dirsync)
			}
			b, err := e.loader("bundle/current.cbnd").Load(true)
			must(t, err)
			if b.Manifest().Version != ver(3) || e.chainSums() != 1 {
				t.Errorf("version %s, or the chain has no record", b.Manifest().Version)
			}
			e.noTemps()
		})
	}
}

// T-S-38, T-S-20: the record write renames the signature file, then the
// archive. The directory sync follows the archive rename with no step between.
func TestTS38RecordWriteSyncOrder(t *testing.T) {
	e := running(t)
	e.putBoth(e.keys()[0], newKey(3, "k3"), ver(3))
	var trace []string
	setStep(t, func(step, name string) error {
		trace = append(trace, step+" "+name)
		return nil
	})
	must(t, func() error { _, err := e.l.Load(false); return err }())
	i := slices.Index(trace, "rename rotation-1.cbnd.tmp")
	if i < 1 || i+1 >= len(trace) {
		t.Fatalf("steps %q have no archive rename", trace)
	}
	if trace[i-1] != "rename rotation-1.sig.tmp" || trace[i+1] != "dirsync ." {
		t.Errorf("steps around the archive rename: %q; want the signature file rename before and the directory sync after", trace[i-1:i+2])
	}
}

// T-S-38, T-S-20: a failed step of the record write gives a state fault. It
// leaves no file of the record and no temporary file. The loader keeps its key.
func TestTS38RecordWriteStepFails(t *testing.T) {
	for _, s := range recordStops() {
		t.Run(s.step+" "+s.name, func(t *testing.T) {
			e := running(t)
			k1 := e.keys()[0]
			e.putBoth(k1, newKey(3, "k3"), ver(3))
			failStep(t, s.step, s.name, errInjected)
			if _, err := e.l.Load(false); err != ErrStateFault {
				t.Fatalf("got %v", err)
			}
			e.absent(1)
			e.noTemps()
			stepFn = nil
			e.putBy(k1, ver(4))
			if _, err := e.l.Load(false); err != nil {
				t.Errorf("old key in memory: %v", err)
			}
		})
	}
}

// T-S-38, T-S-20: a removed record is gone when the directory sync runs. The
// test sees the record at the sync of the write and no file at the sync of the
// removal. This holds when the chain check fails and when the write of the
// version state fails.
func TestTS38RemovedRecordIsSynced(t *testing.T) {
	for _, name := range []string{"chain check fails", "version state write fails"} {
		t.Run(name, func(t *testing.T) {
			e := running(t)
			e.putBoth(e.keys()[0], newKey(3, "k3"), ver(3))
			if name == "chain check fails" {
				calls := 0
				e.l.decompress = func(b []byte) (*Archive, error) {
					if calls++; calls > 1 {
						return nil, ErrArchiveInvalid
					}
					return ReadArchive(b)
				}
			} else {
				must(t, os.MkdirAll(filepath.Join(e.state, "bundle", stateTempName, "x"), 0o700))
			}
			var seen []bool
			setStep(t, func(step, name string) error {
				if step == "dirsync" && name == "." {
					seen = append(seen, e.has("rotation-1.cbnd") || e.has("rotation-1.sig"))
				}
				return nil
			})
			if _, err := e.l.Load(false); err != ErrStateFault {
				t.Fatalf("got %v", err)
			}
			if !slices.Equal(seen, []bool{true, false}) {
				t.Errorf("record present at each directory sync: %v; want [true false]", seen)
			}
			e.absent(1)
		})
	}
}

// leftoverLines returns the log lines of a removed leftover. It checks that no
// line of the probe has a file name or a path of the test.
func (e *env) leftoverLines(p *probe) []map[string]string {
	e.t.Helper()
	s := p.buf.String()
	if strings.Contains(s, "rotation-") || strings.Contains(s, e.state) {
		e.t.Errorf("a log line has a file name or a path: %q", s)
	}
	var out []map[string]string
	for _, m := range logLines(e.t, s) {
		if m["msg"] == "bundle record leftover removed" {
			out = append(out, m)
		}
	}
	return out
}

// wantLeftover checks that the probe has one leftover line, with these members
// and no other one. It also checks the number of events on the queue.
func (e *env) wantLeftover(p *probe, record string, events int) {
	e.t.Helper()
	want := map[string]string{"level": "WARN", "msg": "bundle record leftover removed", "source": "start", "record": record}
	if got := e.leftoverLines(p); len(got) != 1 || !maps.Equal(got[0], want) {
		e.t.Errorf("leftover lines %v; want one line %v", got, want)
	}
	if evs, _ := p.take(e.t); len(evs) != events {
		e.t.Errorf("%d events; want %d", len(evs), events)
	}
}

// wantNoLeftover checks that the probe has no leftover line and no event.
func (e *env) wantNoLeftover(p *probe) {
	e.t.Helper()
	if got := e.leftoverLines(p); len(got) != 0 {
		e.t.Errorf("leftover lines %v; want none", got)
	}
	if evs, _ := p.take(e.t); len(evs) != 0 {
		e.t.Errorf("%d events; want none", len(evs))
	}
}

// T-S-38, T-S-20: a start removes a lone signature file at the next record
// number. Then it syncs the directory, before any other write step. The next
// load of the transition bundle that a record holds works. The start writes one
// log line with the record number. It sends only its bundle_load event.
func TestTS38StartRemovesLoneSignature(t *testing.T) {
	e := running(t)
	e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
	e.copyRecordSig(2)
	var trace []string
	setStep(t, func(step, name string) error {
		trace = append(trace, fmt.Sprintf("%s %s sig=%v", step, name, e.has("rotation-2.sig")))
		return nil
	})
	l := e.loader("bundle/current.cbnd")
	p := e.observe(l)
	if _, err := l.Load(true); err != nil || !l.Healthy() {
		t.Fatalf("start: %v", err)
	}
	e.wantLeftover(p, "2", 1)
	if len(trace) == 0 || trace[0] != "dirsync . sig=false" {
		t.Errorf("steps %q; want the directory sync first, with the file removed", trace)
	}
	e.absent(2)
	if e.chainSums() != 1 {
		t.Error("the chain lost a record")
	}
}

// T-S-38, T-S-20: a start removes a lone signature file of record 8 after
// seven whole records. Record 8 is the last record that a write makes. The
// start syncs the directory and loads a bundle. The chain keeps seven records.
func TestTS38StartRemovesLoneSignatureOfLastRecord(t *testing.T) {
	e := running(t)
	cur := e.keys()[0]
	for i := 1; i <= 7; i++ {
		next := newKey(byte(10+i), fmt.Sprintf("r%d", i))
		e.rotates(cur, next, ver(2+i))
		cur = next
	}
	e.copyRecordSig(8)
	synced := false
	setStep(t, func(step, name string) error {
		if step == "dirsync" && name == "." && !e.has("rotation-8.sig") {
			synced = true
		}
		return nil
	})
	l := e.loader("bundle/current.cbnd")
	p := e.observe(l)
	if _, err := l.Load(true); err != nil || !l.Healthy() {
		t.Fatalf("start: %v", err)
	}
	e.wantLeftover(p, "8", 1)
	if !synced {
		t.Error("no directory sync after the removal")
	}
	e.absent(8)
	if e.chainSums() != 7 {
		t.Error("the chain has not seven records")
	}
}

// T-S-38, T-S-20: a lone signature file with an entry at record 9 above it
// stays a state fault. A write never makes record 9, so the start removes no
// file. This holds for the signature file and for the archive of record 9.
func TestTS38LoneSignatureWithRecordNineAbove(t *testing.T) {
	for _, ext := range []string{"sig", "cbnd"} {
		t.Run("rotation-9."+ext, func(t *testing.T) {
			e := running(t)
			e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
			e.copyRecordSig(2)
			e.write("bundle/"+recordName(9, ext), []byte("x"))
			l := e.loader("bundle/current.cbnd")
			p := e.observe(l)
			e.fault(l, true)
			e.wantNoLeftover(p)
			if !e.has("rotation-2.sig") || !e.has(recordName(9, ext)) {
				t.Error("the start removed a file")
			}
		})
	}
}

// T-S-38, T-S-20: a start removes a lone signature file with no record
// before it. That is the leftover of a crash at the first record. The start
// load then checks the bundle against the compiled trust set only. The
// transition bundle loads and writes its record again. A bundle that the new
// key signs gives bad_sig. The second case checks that the file stays removed.
func TestTS38StartRemovesLoneSignatureOfFirstRecord(t *testing.T) {
	k3 := newKey(3, "k3")
	for _, name := range []string{"transition bundle", "bundle of the new key"} {
		t.Run(name, func(t *testing.T) {
			e := running(t)
			e.rotates(e.keys()[0], k3, ver(3))
			if name != "transition bundle" {
				e.putBy(k3, ver(4))
			}
			must(t, os.Remove(filepath.Join(e.state, "bundle", "rotation-1.cbnd")))
			l := e.loader("bundle/current.cbnd")
			p := e.observe(l)
			_, err := l.Load(true)
			e.wantLeftover(p, "1", 1)
			if name == "transition bundle" {
				if err != nil || e.chainSums() != 1 {
					t.Errorf("got %v, or the record is not whole", err)
				}
			} else if err != ErrBadSig || e.has("rotation-1.sig") {
				t.Errorf("got %v; want bad_sig and no signature file", err)
			}
		})
	}
}

// T-S-38, T-S-20: a failed removal of the signature file of a crash gives a
// state fault. So does a failed directory sync. The next start load tries
// again and works.
func TestTS38StartRemovalFails(t *testing.T) {
	t.Run("removal", func(t *testing.T) {
		e := running(t)
		e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
		// A directory that is not empty at the name cannot be removed.
		must(t, os.MkdirAll(filepath.Join(e.state, "bundle", "rotation-2.sig", "x"), 0o700))
		l := e.loader("bundle/current.cbnd")
		p := e.observe(l)
		e.fault(l, true)
		if got := e.leftoverLines(p); len(got) != 0 {
			t.Errorf("leftover lines %v after a failed removal", got)
		}
		must(t, os.RemoveAll(filepath.Join(e.state, "bundle", "rotation-2.sig")))
		e.copyRecordSig(2)
		if _, err := l.Load(true); err != nil || !l.Healthy() {
			t.Errorf("next start: %v", err)
		}
		e.absent(2)
		e.wantLeftover(p, "2", 1)
	})
	t.Run("directory sync", func(t *testing.T) {
		e := running(t)
		e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
		e.copyRecordSig(2)
		failStep(t, "dirsync", ".", errInjected)
		l := e.loader("bundle/current.cbnd")
		p := e.observe(l)
		if _, err := l.Load(true); err != ErrStateFault || l.Healthy() {
			t.Fatalf("got %v, or healthy", err)
		}
		// The removal worked, so the failed sync still gives the line.
		if got := e.leftoverLines(p); len(got) != 1 || got[0]["record"] != "2" {
			t.Errorf("leftover lines %v after a failed sync; want one for record 2", got)
		}
		stepFn = nil
		if _, err := l.Load(true); err != nil || !l.Healthy() {
			t.Errorf("next start: %v", err)
		}
		// The file is gone, so the next start gives no second line. Only its
		// bundle_load event is on the queue.
		e.wantLeftover(p, "2", 1)
	})
}

// T-S-38, T-S-20: a file that is not the leftover of a crash stays a state
// fault at a start. A start changes no file. The cases are a lone archive and
// a gap. They also are a lone signature file below the top. And they are a lone
// signature file with an entry above it, and one at record 9. The last case is
// a lone archive with a lone signature file above it.
func TestTS38LoneFilesStayFaults(t *testing.T) {
	two := func(e *env) {
		e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
		e.rotates(newKey(3, "k3"), newKey(4, "k4"), ver(4))
	}
	eight := func(e *env) {
		cur := e.keys()[0]
		for i := 1; i <= 8; i++ {
			next := newKey(byte(10+i), fmt.Sprintf("r%d", i))
			e.rotates(cur, next, ver(2+i))
			cur = next
		}
	}
	cases := []struct {
		name string
		do   func(e *env)
	}{
		{"lone archive, first", func(e *env) { e.write("bundle/rotation-1.cbnd", e.read("current.cbnd")) }},
		{"lone archive, at the top", func(e *env) {
			e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
			e.write("bundle/rotation-2.cbnd", e.read("rotation-1.cbnd"))
		}},
		{"gap", func(e *env) {
			e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
			dir := filepath.Join(e.state, "bundle")
			must(e.t, os.Rename(filepath.Join(dir, "rotation-1.cbnd"), filepath.Join(dir, "rotation-2.cbnd")))
			must(e.t, os.Rename(filepath.Join(dir, "rotation-1.sig"), filepath.Join(dir, "rotation-2.sig")))
		}},
		{"lone signature file below the top", func(e *env) {
			two(e)
			must(e.t, os.Remove(filepath.Join(e.state, "bundle", "rotation-1.cbnd")))
		}},
		{"lone signature file with an entry above", func(e *env) {
			e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
			e.copyRecordSig(2)
			e.copyRecordSig(3)
		}},
		{"lone signature file of record 9", func(e *env) {
			eight(e)
			e.copyRecordSig(9)
		}},
		{"lone signature file of record 9, one record", func(e *env) {
			e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
			e.copyRecordSig(9)
		}},
		// No record is whole, so the signature file is not at the next number.
		{"lone archive and lone signature file above it", func(e *env) {
			e.write("bundle/rotation-1.cbnd", e.read("current.cbnd"))
			e.write("bundle/rotation-2.sig", []byte("x"))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := running(t)
			c.do(e)
			l := e.loader("bundle/current.cbnd")
			p := e.observe(l)
			e.fault(l, true)
			e.wantNoLeftover(p)
		})
	}
}

// T-S-20: readChain changes nothing on disk. A bundle directory with only
// rotation-1.cbnd, or only rotation-1.sig, gives a state fault and keeps the
// file.
func TestTS38ReadChainRemovesNothing(t *testing.T) {
	for _, name := range []string{"rotation-1.cbnd", "rotation-1.sig"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.write("bundle/"+name, []byte("x"))
			d, err := os.OpenRoot(filepath.Join(e.state, "bundle"))
			must(t, err)
			defer d.Close()
			if _, err := readChain(d, e.trust, ReadArchive); err != ErrStateFault {
				t.Errorf("got %v", err)
			}
			if !e.has(name) {
				t.Error("readChain removed the file")
			}
		})
	}
}

// T-S-38, T-S-20: only a start load removes a lone signature file. A new
// loader that first loads with start false keeps the file and gives a state
// fault. The check of that load runs in prepare, as the check of a start does.
func TestTS38FirstLoadWithoutStartRemovesNothing(t *testing.T) {
	e := running(t)
	e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
	e.copyRecordSig(2)
	l := e.loader("bundle/current.cbnd")
	p := e.observe(l)
	e.fault(l, false)
	if !e.has("rotation-2.sig") {
		t.Error("the load removed the file")
	}
	e.wantNoLeftover(p)
}

// T-S-38: a start with no leftover writes no leftover line. Its one event is
// the bundle_load event of the load.
func TestTS38StartWithNoLeftoverLogsNothing(t *testing.T) {
	e := running(t)
	e.rotates(e.keys()[0], newKey(3, "k3"), ver(3))
	l := e.loader("bundle/current.cbnd")
	p := e.observe(l)
	if _, err := l.Load(true); err != nil || !l.Healthy() {
		t.Fatalf("start: %v", err)
	}
	if got := e.leftoverLines(p); len(got) != 0 {
		t.Errorf("leftover lines %v; want none", got)
	}
	if evs, _ := p.take(t); len(evs) != 1 {
		t.Errorf("%d events; want 1", len(evs))
	}
}

// T-S-38, T-S-20: the check after the write of a record removes no file. A
// lone signature file at the next number, put there after the start, gives a
// state fault and stays. The new record is removed.
func TestTS38PostWriteCheckRemovesNothing(t *testing.T) {
	e := running(t)
	k1 := e.keys()[0]
	e.write("bundle/rotation-2.sig", []byte("x"))
	e.putBoth(k1, newKey(3, "k3"), ver(3))
	if _, err := e.l.Load(false); err != ErrStateFault {
		t.Fatalf("got %v", err)
	}
	if !e.has("rotation-2.sig") {
		t.Error("the check removed the file")
	}
	e.absent(1)
}
