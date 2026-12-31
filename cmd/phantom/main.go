// Command phantom is the Phantom sensor entry point.
//
// The binary reads one config file. "phantom <path>" loads it and binds the two listen sockets.
// It starts the store, the writer and the checkpointer. It starts the certificate client
// and the decoy listener. Then it waits for SIGINT or SIGTERM.
// SIGHUP loads the bundle again.
// "phantom --check <path>" only validates the file (FR-12). Both modes use the same load function.
// Both modes read acme.ca_root and the tls.certs files and name a bad key.
// --check prints each private list entry with its key path.
// Then it prints the values of privacy.session_cookie and privacy.js_beacon
// with their key paths.
// --check opens no socket, no state directory, no store and no log, and does no DNS lookup (SEC-11).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/listener"
	"github.com/cybagard/cyba-phantom/internal/safefile"
)

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stdout, os.Stderr))
}

// run returns the exit code of the process.
//
// Exit code 2 means a usage error: the flags do not parse, or there is not
// exactly one config path. A first argument "key" with any form other than
// "key retire <config-path>" also gives code 2. So does a first argument
// "clock" with any form other than the reset form. The reset form is
// "clock reset [--forward-hours N | --undo-jump ID] <config-path>" and no
// other. An N that is not 1 to 7 decimal digits also gives code 2. So does
// an N above 2562047. So does an ID that is not 1 to 19 decimal digits. So
// does an ID of 0, or above the largest int64. So do both flags, and a flag
// twice. An unrecovered panic or a fatal runtime error also ends the process
// with code 2. The decoy HTTP servers recover a panic in a TLS handshake or
// a request.
//
// Exit code 1 means one of these causes:
//   - The config file does not load, or a file that it names is not valid.
//   - In serve mode, the queue, a socket, the sensor time, the retention cap
//     or the decoy listener does not start.
//   - In serve mode, the close at stop does not end in its time bound.
//   - In serve mode, a serve call ends with an error.
//   - With key retire, the config does not load, or the user does not own
//     the state directory.
//   - With key retire, the state directory cannot be opened.
//   - With key retire, a sensor runs on the state directory.
//   - With key retire, the store lock cannot be taken.
//   - With key retire, a key part or the signer state names another origin.
//   - With key retire, a key part or the signer state cannot be read.
//   - With clock reset, a check or the store refuses, or N is missing or
//     wrong for the gap.
//   - With clock reset, the start time is after the wall clock, and the ID
//     is missing or names another jump.
//   - With clock reset, the start time is after the wall clock, and the last
//     forward jump has the capped flag.
//   - With clock reset, the last forward jump is smaller than the start time
//     minus the wall clock.
//   - With clock reset and --undo-jump, the start time is not after the
//     wall clock.
//
// Exit code 0 means one of these causes:
//   - With --check, the config is valid.
//   - With key retire, all checks pass and the command prints the result.
//   - With clock reset, the command commits the reset and prints its size.
//   - In serve mode, the close ends in its time bound, and no serve call
//     ends with an error.
//
// Other start failures in serve mode do not change the code. Examples are
// the state directory, the store database and the certificate client. A
// second SIGINT or SIGTERM during the stop kills the process. See serveWith
// for the detail.
func run(args, env []string, stdout, stderr io.Writer) int {
	// A first argument that is exactly "key" always goes to the key commands.
	// A config file with that name is reached as "./key".
	if len(args) > 0 && args[0] == "key" {
		return keyCommand(args[1:], env, stdout, stderr)
	}
	// The same holds for "clock".
	if len(args) > 0 && args[0] == "clock" {
		return clockCommand(args[1:], env, stdout, stderr)
	}
	fs := flag.NewFlagSet("phantom", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // The flag package prints a flag name raw, so run prints a fixed usage line.
	check := fs.Bool("check", false, "validate the config file and exit")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: phantom [--check] <config-path>")
		return 2
	}
	cfg, err := loadWith(fs.Arg(0), env, netFor(*check))
	if err != nil {
		// The error is a joined list of *config.Error. Each one escapes
		// its text and holds no secret value. LoadWith gives a plain
		// error when the Dialer or the Resolver of the Net is nil.
		// netFor always sets both.
		fmt.Fprintln(stderr, err)
		return 1
	}
	// Wall use (ADR-043 decision 1): the bundle `expires` time and the TLS
	// validity are external times.
	c, ok := checkContent(cfg, time.Now(), stderr)
	if !ok {
		return 1
	}
	if *check {
		printPrivateLists(cfg, stdout)
		printSessionCookie(cfg, stdout)
		printJSBeacon(cfg, stdout)
		fmt.Fprintln(stdout, "phantom: config is valid")
		return 0
	}
	c.bootCheck, c.runtimeDir = true, envValue(env, runtimeEnv)
	return serve(cfg, c, stdout, stderr)
}

// serve runs the sensor until SIGINT or SIGTERM (see serveWith). A test replaces it.
// It runs serveOn with the default seams.
var serve = func(cfg *config.Config, c content, stdout, stderr io.Writer) int {
	return serveOn(seams{}, cfg, c, stdout, stderr)
}

// serveOn is serve with the seams sm. A nil field of sm gives the default step.
// It sets the signal handlers before the start, so it catches a signal
// during the start. A SIGHUP asks for a bundle load (see serveWith).
func serveOn(sm seams, cfg *config.Config, c content, stdout, stderr io.Writer) int {
	sm = sm.orDefault()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hup := notifyReload()
	defer signal.Stop(hup)
	p := paramsOf(cfg)
	p.BootCheck, p.RuntimeDir = c.bootCheck, c.runtimeDir
	p, d := sm.serveSetup(p)
	return serveWith(ctx, serveArgs{seams: sm, stop: stop, hup: hup, cfg: cfg, c: c, p: p, d: d, stdout: stdout, stderr: stderr})
}

// printPrivateLists writes one line for each entry of each private list.
// The line has the key path and the canonical prefix of the entry.
func printPrivateLists(cfg *config.Config, w io.Writer) {
	paths := []string{"acme.ca_private", "bundle.fetch_private"}
	for _, list := range []string{"tlog.publish", "alerts.sinks"} {
		for i := range cfg.ListLen(list) {
			paths = append(paths, config.ItemPath(list, i)+".private")
		}
	}
	for _, path := range paths {
		for i, pfx := range cfg.PrivateList(path) {
			fmt.Fprintf(w, "%s[%d]: %s\n", path, i, pfx)
		}
	}
}

// printSessionCookie writes one line with the key path and the effective
// value of privacy.session_cookie.
func printSessionCookie(cfg *config.Config, w io.Writer) {
	fmt.Fprintf(w, "privacy.session_cookie: %t\n", cfg.Must("privacy.session_cookie").Bool)
}

// printJSBeacon writes one line with the key path and the effective value of
// privacy.js_beacon.
func printJSBeacon(cfg *config.Config, w io.Writer) {
	fmt.Fprintf(w, "privacy.js_beacon: %t\n", cfg.Must("privacy.js_beacon").Bool)
}

// These are the file rules of the config loader. The key file rule also
// forbids a read by other. checkContent applies them again to each file
// that it reads.
var (
	parentRule  = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelfOrRoot, Forbid: 0o022}
	pemRule     = safefile.Rule{Type: safefile.Regular, Owner: safefile.OwnerSelfOrRoot, FollowEnd: true, MaxSize: 64 << 10, Forbid: 0o022}
	keyFileRule = safefile.Rule{Type: safefile.Regular, Owner: safefile.OwnerSelfOrRoot, FollowEnd: true, MaxSize: 64 << 10, Forbid: 0o026}
)

// readPEM reads a file with the rules of the loader. Its error has no path.
func readPEM(path string, rule safefile.Rule) ([]byte, error) {
	if err := safefile.CheckPathParents(path, parentRule); err != nil {
		return nil, err
	}
	f, fi, err := safefile.OpenPath(path, rule)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return safefile.ReadAll(f, fi, rule)
}

// keyForms is the text of the accepted key forms.
const keyForms = "the key file has one block of type PRIVATE KEY (PKCS8), RSA PRIVATE KEY (PKCS1) or EC PRIVATE KEY (SEC1)"

// staticLine returns the line for an error of ParseStatic. It names the key
// that can cause the error: one file, or the entry when both files can.
func staticLine(entry string, err error) string {
	switch {
	case errors.Is(err, listener.ErrStaticKey):
		return "phantom: " + entry + ".key_file: " + err.Error() + "; " + keyForms
	case errors.Is(err, listener.ErrStaticCert), errors.Is(err, listener.ErrStaticCA),
		errors.Is(err, listener.ErrStaticKeyKind), errors.Is(err, listener.ErrStaticName),
		errors.Is(err, listener.ErrStaticNotYet), errors.Is(err, listener.ErrStaticExpired):
		return "phantom: " + entry + ".cert_file: " + err.Error()
	}
	return "phantom: " + entry + ": " + err.Error()
}

// checkContent reads acme.ca_root and the files of each tls.certs entry and
// parses them at now. A file that cannot be read gives one line for that
// file, and its entry is not parsed. ParseStatic returns its first error
// only. A parsed entry thus gives at most one line, also when both files are
// bad. A line has the key path and a fixed text. The check does not stop at
// the first failure. It returns false when it wrote a line.
// It returns the parsed values for the start, so the start reads no file again.
func checkContent(cfg *config.Config, now time.Time, stderr io.Writer) (c content, ok bool) {
	ok = true
	fail := func(line string) {
		fmt.Fprintln(stderr, line)
		ok = false
	}
	read := func(key, path string, rule safefile.Rule) ([]byte, bool) {
		b, err := readPEM(path, rule)
		if err != nil {
			fail("phantom: " + key + ": the file cannot be read")
		}
		return b, err == nil
	}
	if v, has := cfg.Get("acme.ca_root"); has && v.Str != "" {
		if data, got := read("acme.ca_root", v.Str, pemRule); got {
			var err error
			if c.roots, err = listener.ParseACMERoots(data); err != nil {
				c.roots = nil
				fail("phantom: acme.ca_root: " + err.Error())
			}
		}
	}
	for i := range cfg.ListLen("tls.certs") {
		entry := config.ItemPath("tls.certs", i)
		name, _ := cfg.ItemField("tls.certs", i, "name")
		cf, _ := cfg.ItemField("tls.certs", i, "cert_file")
		kf, _ := cfg.ItemField("tls.certs", i, "key_file")
		certPEM, certOK := read(entry+".cert_file", cf.Str, pemRule)
		keyPEM, keyOK := read(entry+".key_file", kf.Str, keyFileRule)
		if !certOK || !keyOK {
			continue
		}
		cert, err := listener.ParseStatic(name.Str, certPEM, keyPEM, now)
		if err != nil {
			fail(staticLine(entry, err))
			continue
		}
		c.static = append(c.static, listener.StaticEntry{Name: name.Str, Cert: cert})
	}
	return c, ok
}

// content holds the values that checkContent parsed.
// roots is nil without acme.ca_root.
// static has one entry for each tls.certs entry that parsed.
// When checkContent returns ok, all entries parsed.
// run also sets bootCheck and runtimeDir from its environment (SEC-44).
// bootCheck turns on the check for a sync fault of the same boot.
// runtimeDir is the value of RUNTIME_DIRECTORY.
type content struct {
	roots      *listener.ACMERoots
	static     []listener.StaticEntry
	bootCheck  bool
	runtimeDir string
}

// loadWith is the one load function of both modes. A test replaces it to see the Net.
var loadWith = config.LoadWith

// netFor returns the Net of the load: the system Net, or noNet for --check.
func netFor(check bool) config.Net {
	if check {
		return config.Net{Dialer: noNet{}, Resolver: noNet{}}
	}
	return config.SystemNet()
}

// noNet is the Dialer and the Resolver of --check: each call fails and uses no network.
type noNet struct{}

var errNoNet = errors.New("network access is not allowed with --check")

func (noNet) DialContext(context.Context, string, string) (net.Conn, error) { return nil, errNoNet }

func (noNet) LookupHost(context.Context, string) ([]string, error) { return nil, errNoNet }
