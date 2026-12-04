// Command bundle-sign makes and signs a bundle for the vendor (SEC-24).
//
// Usage:
//
//	bundle-sign keygen <key_id> <key-file>
//	bundle-sign pack <dir> <out.cbnd>
//	bundle-sign sign <key_id> <key-file> <archive> <out.sig>
//	bundle-sign cosign <key_id> <key-file> <archive> <sig-file> <out.sig>
//	bundle-sign seal <install.pub> <version> <key_id> <out-file>
//	bundle-sign verify <trust-file> <archive> <sig-file>
//
// keygen makes a private key file with mode 0600. The file holds one line:
// "<key_id> <base64 seed>" and a newline. keygen never writes over a file. It
// prints the public key line "<key_id> <base64>" first, then it makes the key
// file. That line is one line of a trust file. keygen never prints the private
// key. If keygen cannot print the line, it makes no key file. For its stdout,
// keygen refuses only the null device. It cannot detect another stdout that
// drops the line. A line printed before a failure is not valid. When keygen
// exits 1, the vendor discards the printed line.
//
// pack writes the files below dir as a gzip tar archive with USTAR headers
// only. dir must have a regular file manifest.json at its top level. If a name
// does not fit USTAR, pack gives an error and makes no output file.
//
// sign reads the archive one time and writes the signature line. It refuses a
// key_id that is not the key ID in the key file. It reads a key file only when
// the file is regular, belongs to the effective user, and has one link. The
// key file must have no group or other bit. keygen and sign check the
// directories of the key file. Each must belong to the effective user or root.
// Each must have no group or other write bit. keygen and sign make the key
// path absolute and clean it as text first. So "lnk/.." names the directory
// that holds lnk, and a trailing "/" has no effect.
//
// cosign adds the second line of a transition bundle. sig-file must hold
// one line of the signature form, and key_id must not be the key ID of that
// line. cosign reads the archive one time. It makes no output file unless
// bundle.ReadArchive accepts the archive. bundle.ReadArchive checks the form
// only. The manifest must pass bundle.ParseManifest and have a rotation
// member. Its key_id must be the key_id argument. rotation.from must be the
// key ID of that line. rotation.key must be the public key of the key file.
// cosign makes the new line over the bytes that it checked, with the same key
// file rules as sign. It writes the old line and the new line to out.sig.
// cosign does not verify the signature of the old line: it has no public key
// for it. It does not check min_engine against the engine version, the expiry
// against the clock, or the seed. Run verify after cosign.
//
// seal makes the file secrets/token.key for a proprietary bundle. install.pub
// is the public key file of the sensor: canonical base64 of 32 bytes and a
// newline. version and key_id are the values of the manifest. The seed is made
// in bundle.SealSeed. The tool never holds it and never prints it. A seal for
// one version or key ID does not open in a bundle of another.
//
// verify calls bundle.CheckSigned with the keys of the trust file. That is the
// signature and key rule of the loader. verify does not know the transition
// records of a sensor. It does not check min_engine against the engine version
// or the expiry against the clock. It does not check the version state or the
// seed. A transition bundle needs the line of a key of the trust file and the
// line of its new key. Another bundle needs a valid line of its manifest key
// ID. verify prints the key IDs that verified.
//
// Each output file is made with safefile.CreateNew. The tool writes the data
// to the temporary file "<name>.tmp", syncs it and links it to the output
// name. Then it removes the temporary name and syncs the directory. The output
// name never holds a part of the data. For a new name, a failed or interrupted
// write leaves no file or all the data. An existing name gives an
// error, and the file stays as it was. The next write of a name removes an
// old "<name>.tmp". An entry at that name is removed. A directory that is not
// empty there gives an error. So an output name needs 4 bytes free for ".tmp"
// below the name length limit of the file system. On a file system with a
// limit of 255 bytes, a name of more than 251 bytes is refused. The same limit
// applies to the key file name of sign and cosign. keygen prints the public
// line before it writes the key file. A failure before the link leaves no key
// file. After the link, the key file has the key of the printed line, also
// when the write then fails. For each output, the tool makes the path absolute
// and cleans it as text before the write. So "x.sig/" and "a/../x.sig" give
// the file x.sig.
// After a crash at the removal of the temporary name, the output file has two
// links. The bundle loader refuses a signature or archive with two links.
// Remove "<name>.tmp" to fix it. sign and cosign remove "<key-file>.tmp"
// before they read the key file, so they accept such a key file.
// Only keygen checks the directory of its output file. pack, sign, cosign and
// seal do not. Use a directory that only you can write. If not, another user
// can replace a name.
//
// Every error text is fixed. Exit codes: 0 success, 1 failure, 2 usage.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cybagard/cyba-phantom/internal/bundle"
	"github.com/cybagard/cyba-phantom/internal/safefile"
)

// maxFile is the cap of a bundle file. maxSig is the cap of a signature file.
// maxSmall is the cap of the other files.
const (
	maxFile  = 8 << 20
	maxSig   = 1 << 10
	maxSmall = 4 << 10
)

var (
	errUsage = errors.New(`bundle-sign: usage:
  bundle-sign keygen <key_id> <key-file>
  bundle-sign pack <dir> <out.cbnd>
  bundle-sign sign <key_id> <key-file> <archive> <out.sig>
  bundle-sign cosign <key_id> <key-file> <archive> <sig-file> <out.sig>
  bundle-sign seal <install.pub> <version> <key_id> <out-file>
  bundle-sign verify <trust-file> <archive> <sig-file>`)
	errKeyID      = errors.New("bundle-sign: key ID is not valid")
	errDupID      = errors.New("bundle-sign: key ID is already in the signature file")
	errSig        = errors.New("bundle-sign: signature file is not valid")
	errTransition = errors.New("bundle-sign: archive is not the transition bundle of these keys")
	errSeal       = errors.New("bundle-sign: version, key ID or install key is not valid")
	errKey        = errors.New("bundle-sign: key file is not usable")
	errRead       = errors.New("bundle-sign: cannot read an input file")
	errWrite      = errors.New("bundle-sign: cannot write the output file")
	errTrust      = errors.New("bundle-sign: trust file is not valid")
	errVerify     = errors.New("bundle-sign: bad_sig")
	errName       = errors.New("bundle-sign: a name does not fit the ustar form")
	errPack       = errors.New("bundle-sign: directory cannot be packed")
)

var b64 = base64.StdEncoding

// main asks for SIGPIPE signals. Then a write to a broken pipe on stdout or
// stderr fails with EPIPE. The program does not exit with the signal.
func main() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmds := map[string]struct {
		n  int
		do func(a []string, out io.Writer) error
	}{"keygen": {2, keygen}, "pack": {2, pack}, "sign": {4, sign},
		"cosign": {5, cosign}, "seal": {4, seal}, "verify": {3, verify}}
	err := errUsage
	if len(args) > 0 {
		if c, ok := cmds[args[0]]; ok && len(args) == c.n+1 {
			err = c.do(args[1:], stdout)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		if err == errUsage {
			return 2
		}
		return 1
	}
	return 0
}

// readFile reads the regular file at path, with at most limit bytes. A key file
// must also belong to the effective user, have no group or other bit, and have
// one link. A failure gives fail.
func readFile(path string, limit int64, key bool, fail error) ([]byte, error) {
	r := safefile.Rule{Type: safefile.Regular, Owner: safefile.OwnerAny, MaxSize: limit}
	if key {
		r.Owner, r.Forbid, r.OneLink = safefile.OwnerSelf, 0o077, true
	}
	abs, _ := filepath.Abs(path)
	f, fi, err := safefile.OpenPath(abs, r)
	if err != nil {
		return nil, fail
	}
	defer f.Close()
	if b, err := safefile.ReadAll(f, fi, r); err == nil {
		return b, nil
	}
	return nil, fail
}

// readInput reads every input file. Tests replace it to count the reads.
var readInput = readFile

var keyDirRule = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelfOrRoot, Forbid: 0o022}

// outDirRule is the directory rule of the output files other than the key
// file. It accepts each directory that the tool accepted before: any owner
// and any mode bits.
var outDirRule = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerAny}

// writeNew makes the file at path with mode perm and writes b. It uses
// safefile.CreateNew in the directory of the absolute path, with the directory
// rule dir. It never overwrites an entry. Each failure gives errWrite.
func writeNew(path string, b []byte, perm fs.FileMode, dir safefile.Rule) error {
	abs, _ := filepath.Abs(path)
	root, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return errWrite
	}
	defer root.Close()
	w := safefile.WriteRule{Mode: perm, Temp: safefile.TempFixed, Dir: dir}
	if safefile.CreateNew(root, filepath.Base(abs), b, w) != nil {
		return errWrite
	}
	return nil
}

// removeLeftover removes the entry at "<key path>.tmp", for example the file
// of an interrupted keygen.
// It follows no link at that name. The directory path can hold a link, as in
// checkKeyDir. A missing file is no error and gets no removal. A read-only
// file system refuses the removal of a name that is not there. A failed
// removal gives errKey.
func removeLeftover(keyPath string) error {
	abs, _ := filepath.Abs(keyPath)
	root, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return errKey
	}
	defer root.Close()
	tmp := filepath.Base(abs) + ".tmp"
	if _, err := root.Lstat(tmp); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil || root.Remove(tmp) != nil {
		return errKey
	}
	return nil
}

// checkKeyDir checks the directory of the key file and all its parents. A
// failure gives errKey. The key file can be absent, so the check of the
// directory itself uses OpenPath.
func checkKeyDir(path string) error {
	abs, _ := filepath.Abs(path)
	dir := filepath.Dir(abs)
	if safefile.CheckPathParents(dir, keyDirRule) != nil {
		return errKey
	}
	r := keyDirRule
	r.FollowEnd = true
	f, _, err := safefile.OpenPath(dir, r)
	if err != nil {
		return errKey
	}
	_ = f.Close()
	return nil
}

// isNull is true when out is the null device. The Go runtime opens it on a
// closed stdout.
func isNull(out io.Writer) bool {
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	null, nullErr := os.Stat(os.DevNull)
	return err == nil && nullErr == nil && os.SameFile(fi, null)
}

// keyLine makes the public key line. bundle.ParseKeyLine checks the key ID.
func keyLine(keyID string, pub ed25519.PublicKey) (string, error) {
	line := keyID + " " + b64.EncodeToString(pub)
	if _, _, ok := bundle.ParseKeyLine(line); !ok {
		return "", errKeyID
	}
	return line, nil
}

func keygen(a []string, out io.Writer) error {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	line, err := keyLine(a[0], pub)
	if err != nil {
		return err
	}
	// keygen uses one absolute path for the check and the write.
	path, _ := filepath.Abs(a[1])
	if err := checkKeyDir(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) || isNull(out) {
		return errWrite
	}
	if err := printLine(out, line); err != nil {
		return err
	}
	return writeNew(path, []byte(a[0]+" "+b64.EncodeToString(priv.Seed())+"\n"), 0o600, keyDirRule)
}

// printLine writes the text and a newline to out. A failure gives errWrite.
func printLine(out io.Writer, text ...any) error {
	if _, err := fmt.Fprintln(out, text...); err != nil {
		return errWrite
	}
	return nil
}

// loadKey reads the key file. It holds the key ID, one space, the canonical
// base64 text of a 32-byte seed, and a newline. The key ID in the file must be
// keyID.
func loadKey(keyID, keyPath string) (ed25519.PrivateKey, error) {
	if err := checkKeyDir(keyPath); err != nil {
		return nil, err
	}
	if err := removeLeftover(keyPath); err != nil {
		return nil, err
	}
	b, err := readInput(keyPath, maxSmall, true, errKey)
	if err != nil {
		return nil, err
	}
	text, ok := strings.CutSuffix(string(b), "\n")
	id, enc, found := strings.Cut(text, " ")
	seed, err := b64.DecodeString(enc)
	if !ok || !found || err != nil || len(seed) != ed25519.SeedSize || b64.EncodeToString(seed) != enc {
		return nil, errKey
	}
	if id != keyID {
		return nil, errKeyID
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if _, err := keyLine(keyID, priv.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	return priv, nil
}

// sigLine makes one signature line over the archive bytes.
func sigLine(keyID string, priv ed25519.PrivateKey, archive []byte) string {
	return keyID + " " + b64.EncodeToString(ed25519.Sign(priv, bundle.SigMessage(archive))) + "\n"
}

// signLine makes one signature line. It reads the archive one time.
func signLine(keyID, keyPath, archivePath string) (string, error) {
	priv, err := loadKey(keyID, keyPath)
	if err != nil {
		return "", err
	}
	archive, err := readInput(archivePath, maxFile, false, errRead)
	if err != nil {
		return "", err
	}
	return sigLine(keyID, priv, archive), nil
}

func sign(a []string, _ io.Writer) error {
	line, err := signLine(a[0], a[1], a[2])
	if err == nil {
		err = writeNew(a[3], []byte(line), 0o644, outDirRule)
	}
	return err
}

func cosign(a []string, _ io.Writer) error {
	prev, err := readInput(a[3], maxSig, false, errRead)
	if err != nil {
		return err
	}
	ids, ok := bundle.SigKeyIDs(prev)
	if !ok || len(ids) != 1 {
		return errSig
	}
	if ids[0] == a[0] {
		return errDupID
	}
	priv, err := loadKey(a[0], a[1])
	if err != nil {
		return err
	}
	archive, err := readInput(a[2], maxFile, false, errRead)
	if err != nil {
		return err
	}
	if !transitionOf(archive, a[0], ids[0], priv.Public().(ed25519.PublicKey)) {
		return errTransition
	}
	return writeNew(a[4], append(prev, sigLine(a[0], priv, archive)...), 0o644, outDirRule)
}

// transitionOf is true when archive is a bundle archive with a transition
// manifest. Its key_id is newID. rotation.from is oldID. rotation.key is pub.
func transitionOf(archive []byte, newID, oldID string, pub ed25519.PublicKey) bool {
	a, err := bundle.ReadArchive(archive)
	if err != nil {
		return false
	}
	raw, _ := a.File("manifest.json")
	m, err := bundle.ParseManifest(raw)
	return err == nil && m.Rotation != nil && m.KeyID == newID &&
		m.Rotation.From == oldID && bytes.Equal(m.Rotation.Key[:], pub)
}

// seal reads the install public key. The text is the canonical base64 of 32
// bytes and a newline. bundle.SealSeed makes the seed and seals it, so this
// tool never holds the seed.
func seal(a []string, _ io.Writer) error {
	text, err := readInput(a[0], maxSmall, false, errRead)
	if err != nil {
		return err
	}
	enc, ok := strings.CutSuffix(string(text), "\n")
	pub, err := b64.DecodeString(enc)
	if !ok || err != nil || len(pub) != 32 || b64.EncodeToString(pub) != enc {
		return errSeal
	}
	sealed, err := bundle.SealSeed(pub, a[1], a[2])
	if err != nil {
		return errSeal
	}
	return writeNew(a[3], sealed, 0o644, outDirRule)
}

func verify(a []string, out io.Writer) error {
	text, err := readInput(a[0], maxSmall, false, errRead)
	if err != nil {
		return err
	}
	var trust bundle.TrustSet
	rows, ok := strings.CutSuffix(string(text), "\n")
	for _, row := range strings.Split(rows, "\n") {
		id, key, valid := bundle.ParseKeyLine(row)
		ok = ok && valid
		trust = append(trust, bundle.TrustKey{KeyID: id, PublicKey: key, Class: bundle.ClassProprietary})
	}
	if !ok || trust.Check(nil) != nil {
		return errTrust
	}
	archive, err := readInput(a[1], maxFile, false, errRead)
	if err != nil {
		return err
	}
	sig, err := readInput(a[2], maxSig, false, errRead)
	if err != nil {
		return err
	}
	ids, err := bundle.CheckSigned(archive, sig, trust)
	if err != nil {
		return errVerify
	}
	return printLine(out, "valid:", strings.Join(ids, " "))
}

// pack builds the whole archive in memory. An error before writeNew leaves no
// output file. If writeNew fails, a new name has no file or all the data, and
// an old file stays. The package comment says when.
func pack(a []string, _ io.Writer) error {
	root, _ := filepath.Abs(a[0])
	if fi, err := os.Lstat(filepath.Join(root, "manifest.json")); err != nil || !fi.Mode().IsRegular() {
		return errPack
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || (!d.IsDir() && !d.Type().IsRegular()) {
			return errPack
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		data, err := readInput(p, bundle.MaxEntryBytes, false, errPack)
		if err != nil {
			return err
		}
		hdr := &tar.Header{Name: filepath.ToSlash(rel), Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data)), Format: tar.FormatUSTAR}
		if tw.WriteHeader(hdr) != nil {
			return errName
		}
		if _, err := tw.Write(data); err != nil {
			return errPack
		}
		return nil
	})
	if err != nil {
		return err
	}
	if tw.Close() != nil || zw.Close() != nil || buf.Len() > maxFile {
		return errPack
	}
	if _, err := bundle.ReadArchive(buf.Bytes()); err != nil {
		return errPack
	}
	return writeNew(a[1], buf.Bytes(), 0o644, outDirRule)
}
