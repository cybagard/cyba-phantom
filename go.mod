module github.com/cybagard/cyba-phantom

// The build pins the exact release via GOTOOLCHAIN=go1.27.3 (Makefile,
// CI env). When the local toolchain differs, Go downloads that release
// with checksum verification. Thus every build uses the same Go, and the
// two-build hash compare (T-P-07) is meaningful. The first require block
// holds the direct modules. Each one has a use below.
// go.yaml.in/yaml/v3 is the YAML parser (SEC-11).
// golang.org/x/mod holds the tlog tiles and proofs and the signed
// checkpoint notes (sumdb/tlog, sumdb/note; ADR-002, SEC-16).
// modernc.org/sqlite is a CGO-free SQLite for the event store (ADR-002,
// SEC-20; C1). github.com/caddyserver/certmagic gets the ACME certificates
// of the decoy listener (FR-01, SEC-21). go.uber.org/zap gives certmagic
// a logger that logs nothing. golang.org/x/net gives the tests an HTML
// parser. Other modules also put x/net into the release binaries.
// golang.org/x/sys/cpu finds hardware AES at the start (SEC-33).
// golang.org/x/sys/unix reads the boot clock of the sensor time.
// The test modules pebble/v2 and challtestsrv are named below.
// golang.org/x/net must stay at v0.60.0 or later (HTTP/2 fixes
// GO-2026-6603, -6610, -6611, -6612, -6617); certmagic v0.25.6 asks only
// for v0.59.0. A certmagic bump names the new acmez and x/net versions
// and its vulnerability check. github.com/letsencrypt/pebble/v2 and
// github.com/letsencrypt/challtestsrv (MPL-2.0) are test dependencies
// only: the ACME test server of T-I-01 runs in the test process; they are
// not in the release binaries. x/mod must stay at
// v0.40.0 or later: earlier versions do not check every tile against its
// parent in tlog.TileHashReader (GO-2026-6179). modernc.org/sqlite
// v1.63.0 contains SQLite 3.54.1. The pull request that changes the
// modernc.org/sqlite version names the new SQLite version and its
// sqlite.org CVE check. The second require block holds the indirect
// modules.
go 1.27.3

require (
	github.com/caddyserver/certmagic v0.25.6
	github.com/letsencrypt/challtestsrv v1.5.0
	github.com/letsencrypt/pebble/v2 v2.10.3
	go.uber.org/zap v1.28.0
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/mod v0.43.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
	modernc.org/sqlite v1.63.0
)

require (
	github.com/caddyserver/zerossl v0.1.6 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/klauspost/cpuid/v2 v2.4.0 // indirect
	github.com/libdns/libdns v1.1.1 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mholt/acmez/v3 v3.1.7 // indirect
	github.com/miekg/dns v1.1.73 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/zeebo/blake3 v0.2.4 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.uber.org/zap/exp v0.3.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
