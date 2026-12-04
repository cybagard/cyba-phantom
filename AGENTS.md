# Agent instructions — cyba-phantom

**Phantom** — a self-hosted sensor that plants prompt-injection bait on decoy vhosts, fingerprints every session, scores traffic into `human` / `crawler` / `agent-likely` / `agent-confirmed`, alerts within 60 s, and records every event, of which evidence events are kept in a tamper-evident Merkle log with Ed25519-signed checkpoints (ADR-007). Target host: 1 vCPU / 512 MB / 20 GB, Ubuntu 24.04.

The full spec kit lives in the private sibling repository (documentation-only, canonical). A synced read-only copy of the traceability inputs and of the open interface sections ships in `spec/`. This file mirrors the core constraints of the spec kit, so that the repo is self-contained. In the multi-root workspace both are visible. If they disagree, the spec kit wins.

## Licensing (ADR-006) — read first

- All code in this repo is Apache-2.0, forever. No BSL, no source-available, no closed code.
- The only proprietary artifacts are **content**: signed `.cbnd` bundles (live trap templates, fingerprint tables, scoring rules, token HMAC seeds), distributed out-of-repo under a content license.
- Never commit live or production-grade traps, fingerprint tables, scoring rules, or token seeds. `bundles/reference/` holds a *stale* research-grade reference bundle only (C9: nothing in the open repo is a turnkey attack kit).
- Code review rule: no proprietary constants in `internal/`. The open engine loads content from a bundle; `internal/bundle` (load + Ed25519 verify, open code) is the only path content enters the system.

## Constitution (C1–C10)

These rules override any requirement, ticket, or convenience; a PR that breaks one is rejected even if all tests pass. Normative text: the constitution in the private sibling repo. This table is a mirror — if the internal constitution changes, update this table in the same change.

| Rule | Digest |
|------|--------|
| C1 | One statically linked Go process. No sidecars, Docker, reverse proxy, or external DB daemon. A feature needing a second process is redesigned or dropped. |
| C2 | 512 MB ceiling: steady-state RSS ≤ 60 MB; every request-path allocation is bounded by config. Unbounded growth is a P0. |
| C3 | Under overload, degrade fidelity (drop to per-IP counters), never availability. Restart is acceptable; OOM-kill is not. |
| C4 | The sensor is passive: it never executes, evaluates, proxies, or fetches request-derived content, and never contacts a visiting IP. Outbound is allow-listed: ACME, alert sinks, checkpoint publisher, bundle server. |
| C5 | Every alert is backed by an event whose hash is in the Merkle log *before* the alert is sent; a third party verifies inclusion from checkpoint + event alone. |
| C6 | Honest attribution: bands `human` / `crawler` / `agent-likely` / `agent-confirmed`; `agent-confirmed` requires a callback via an instruction-only surface. Callbacks are never presented as compromises. |
| C7 | Verification open (Apache-2.0: log format, schema, SDK, verifier, skeleton, token scheme); live trap templates, fingerprint tables, scoring rules, and token HMAC seeds are closed, shipped as signed bundles. Raw data never ships (ADR-008). |
| C8 | Privacy by default: raw IPs live 7 days, then HMAC-hash (rotating daily key); raw events live 30 days, then aggregates only. Bodies stored to 4 KB. |
| C9 | Nothing in the open repo is a turnkey attack kit: reference traps are stale, documented as research artifacts (§202c). |
| C10 | No requirement without a test ID, no test without a requirement ID. CI regenerates the traceability matrix and fails on orphans. |

## Layout

| Path | Role (open code; content marked ◆ arrives via bundle) |
|------|--------------------------------------------------------|
| `cmd/phantom` | main: config, wiring, run loop |
| `cmd/phantom-verify` | verifier CLI: checkpoint signature, consistency with a prior checkpoint and the state, and inclusion proof of an event |
| `internal/listener` | TLS via certmagic (ACME); ClientHello capture for JA4; connection caps (total and for each source address), read limits and header caps for each decoy connection |
| `internal/bait` | decoy vhosts, template rendering, per-session token injection, callback surfaces, JS beacon |
| `internal/bundle` | bundle load + Ed25519 verify, hot-reload — the only path to content |
| `internal/bundle/fetch` | HTTPS client of the bundle fetch: gets the archive and the signature file through the egress guard |
| `internal/token` | mint/verify canary tokens (◇ code; HMAC ◆ seeds from bundle) |
| `internal/event` | event types, canonical JSON, hashing, bounded queue |
| `internal/store` | modernc SQLite (CGO-free), WAL, batched single writer, migrations, retention |
| `internal/tlog` | tiled Merkle log (`sumdb/tlog`), checkpoint signing, publish queue |
| `internal/tlog/verifier` | the checks that a third party runs on the log: signed checkpoint parser, event leaf hash, inclusion proof; no file and no network. It also holds the checkpoint body writer and `SignCheckpoint` |
| `internal/verify` | reads and checks the inputs of the open verifier (key, checkpoint, event, proof file) and keeps its state |
| `internal/egress` | the fixed rule that decides if the sensor can connect to an address |
| `internal/safefile` | opens and checks files with one rule type, before and after the open |
| `internal/sensortime` | clocks and stored state of the sensor time: boot clock, boot id |
| `internal/session` | day key of the session id and of `ip_hmac` |
| `internal/testutil` | helpers that tests of more than one package share |
| `internal/config` | one YAML file + env overrides, `--check` |
| `tools/` | Go tools: `trace` (traceability check), `dco` (sign-off and commit identity check), `bundle-sign` (make and sign a bundle). More Go tools: `stelint` (comment line and sentence length limits), `mutatepkg` (package finder for `make mutate`), `pins` (the Go version and the image agree in `go.mod`, `Makefile`, `ci.yml` and the Dockerfile). Scripts: `mirror-diff.sh` (constitution table check), `coverage.sh` (coverage gate), `mutate-go.sh` (go wrapper for `make mutate`) |
| `spec/` | synced read-only mirror of the canonical spec documents (01, 04 open sections, 07, 08, manifest, golden table) — the traceability inputs and the open interfaces |
| `bundles/reference/` | stale reference bundle (Apache-2.0, in-repo) |
| `test/` | simulator personas, fixtures, chaos (test IDs per the spec kit) |

## Hard rules

- One process, static, CGO-free (`CGO_ENABLED=0`; modernc SQLite, not mattn). TLS terminates in-process so the ClientHello is visible for JA4.
- Memory: `GOMEMLIMIT=256MiB`, systemd `MemoryMax=300M`. No unbounded allocation on the request path; attach a `go test -bench -benchmem` diff to any hot-path PR; no per-request goroutines beyond net/http's own.
- Ordering invariant (C5, ADR-005): tlog append succeeds before an event is observable; the alerter consumes only sessions whose events have leaf indices. A failed tlog write stops alerts and fires an ops alert — fail closed on evidence, never on availability.
- Bands move only upward past `agent-likely` (no downgrade after an alert; evidence must stay stable). Score change writes a `score_change` event.
- Overload path: drop to per-IP counters, count `dropped_events`, keep serving and keep alerting (≤ 60 s).
- Outbound is the C4 allow-list only. A feature needing another outbound destination breaks C4 and is redesigned or dropped.
- Detection is rule tables over discrete signals, loaded from the bundle (ADR-004). No in-process ML; alerts must remain explainable.
- Fingerprint signals are limited to S1–S8 in the detection spec — no IP reputation, geo, ASN, or any outbound lookup at request time (C4 + C8).

## Spec loop

- The spec kit (private sibling repo) defines reading order and ID conventions. Each task names the requirement IDs it satisfies and the test IDs that must pass.
- Definition of done per task: named tests pass (`go test -race`, coverage threshold held); no new per-request goroutines (bench diff attached); `tools/trace` green; constitution checklist (C1–C10) answered in the PR body; `docs/` updated when an interface changes.
- No requirement without a test ID, no test without a requirement ID (C10).
- Write all prose in ASD-STE100 (Simplified Technical English): docs, comments, commit messages, PR text, and user-facing strings. See `GOVERNANCE.md`.

## Commands

- `make all` — build, lint (gofmt, vet, `tools/stelint`), `go mod tidy -diff`, the coverage gate and `make perf`. The coverage gate runs the tests with `-race`. Then `make all` runs the C10 trace check (`tools/trace` over `spec/`) and the constitution-table mirror check. The trace target also checks that each test ID up to `TRACE_MILESTONE` has a Go test or a marker. The lint step needs the ref `origin/main`, or `BASE=<sha>`. `make all` does not run three checks of the ci workflow. `make fill` needs a small tmpfs. `make coldstart` needs root and a free `/var/lib/phantom`. `make dco` needs BASE and HEAD. The reader oracle test needs GNU tar 1.35 and Python 3.13. Without them it skips, but in the devcontainer and in CI it fails.
- `make perf` — the T-P-07 gate. Two builds must hash identically. The binary must be statically linked and ≤ 25 MB. Outside the cgroup, it gets the toolchain and the modules and compiles the dependency and standard-library packages. Inside a 1 vCPU / 512 MB cgroup, it compiles the module packages, links the binary and runs the checks. Locally, a check that cannot run (no systemd, no readelf) is skipped with a note. CI sets `PERF_STRICT=1`, so in CI each skip fails.
- `make coverage` — the 07 §1 coverage gate: a floor for each package, in the table of `tools/coverage.sh`. A package without a row fails the gate. The floor is 80 % or more on `internal/{token,score,tlog,limiter,store}`. The release build (`CGO_ENABLED=0`) and the `-race` build must have the same packages and Go files. The gate measures only the GOOS and GOARCH of the host.
- `make fixtures` — writes the vector hashes in `internal/event/testdata` and the golden signed note in `internal/tlog/verifier/testdata/notes.txt`; nobody edits these values by hand (`test/README`).
- `make dco BASE=<sha> HEAD=<sha>` — DCO sign-off and commit identity check across a commit range (CI runs it on every PR).

The floor for any change: `go build ./...`, `go vet ./...`, `go test -race ./...`.

## Non-choices (explicit — do not reintroduce)

nginx/Caddy (second process, hides ClientHello), Postgres, Python/Node, Docker, packet capture, LLM-generated decoy responses, ML fingerprinting, blocking/tarpitting (the sensor observes; blocking is the customer's WAF job).
