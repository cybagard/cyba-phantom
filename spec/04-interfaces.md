# 04 — Interfaces

§1 (decoy listener) and §4 (bundle format) hold closed content (C7, C9). They are not in this file. The section numbers do not change.

## 2. Ops listener (`127.0.0.1:9443`, TLS with self-signed or configured cert, basic auth)
| Route | Purpose |
|-------|---------|
| `GET /` | dashboard (bands last 24 h, alerts, bundle version, queue depth, drops, RSS, disk) |
| `GET /sessions?band=&since=` | table, paginated 100 |
| `GET /session/{id}` | signals, events, proof link |
| `GET /proof/{event_id}` | JSON inclusion proof + latest checkpoint |
| `GET /metrics` | Prometheus text (FR-15) |
| `GET /healthz` | 200 if writer, tlog and listener healthy; 503 otherwise, also while the writer pauses for disk (SEC-40). Each tile-read error stops the tlog: a changed, short or missing tile, and also a mode error or an I/O error. The tlog stays not healthy until the operator opens the log again (SEC-16) |
| `POST /reload` | bundle reload (also SIGHUP); coalesced, and two swaps are at least 30 s apart (SEC-34) |

**Clock metrics (SEC-40, ADR-043).** `GET /metrics` has these series of the sensor time S:

- `phantom_clock_wall_offset_seconds` (gauge): wall clock minus S;
- `phantom_clock_before_epoch` (gauge): 1 while S is before 2026-01-01 UTC, else 0;
- `phantom_clock_wall_differs_total`: each check with wall clock and S more than 1 h apart;
- `phantom_clock_step_back_total`: each check with a wall time before the wall time of the check before it;
- `phantom_clock_catch_up_seconds_total` and `phantom_clock_catch_up_budget_exhausted_total`: the catch-up of S after the first 6 h of a host boot;
- `phantom_clock_jump_seconds_total`, label `kind` (`start`, `grace` or `reset`): the forward jumps of S and the resets. A grace jump is one in the first 6 h, or while S is before the epoch.
- `phantom_clock_jump_capped_total`: each grace jump that adds no `clock_jump` row, because the table has 4 096 rows or more (ADR-043 amendment 2026-12-28);

The dashboard shows the offset. `GET /healthz` does not use these series.

## 3. Config (`/etc/phantom/config.yaml`)
```yaml
listen: { http: ":80", https: ":443" }
ops:    { listen: "127.0.0.1:9443", basic_auth_htpasswd: "/etc/phantom/htpasswd" }
acme:   { email: "sec@example.com", ca: "letsencrypt", cache_dir: "/var/lib/phantom/certs", names: [ "decoy.example.com" ] }
tls:    { certs: [] }
bundle: { path: "/var/lib/phantom/bundle/current.cbnd", fetch_url: "", fetch_interval: "6h" }
limits: { max_conns: 2000, body_bytes: 65536, header_bytes: 16384, per_ip_rps: 50, per_ip_burst: 200, queue_depth: 4096 }
store:  { path: "/var/lib/phantom/events.db", max_bytes: 10737418240, retention_days: { ip: 7, raw: 30, events: 90 } }
tlog:   { dir: "/var/lib/phantom/tlog", origin: "phantom/<install_id>", checkpoint_interval: "1h",
          publish: [ { type: "https-put", url: "https://…", token_env: "CKPT_TOKEN" } ] }
alerts:
  min_band: agent-likely
  page_credentials: true
  sinks:
    - { type: webhook, url: "https://…", hmac_secret_env: "ALERT_HMAC" }
    - { type: syslog, addr: "tls://logs.example.com:6514" }
    - { type: smtp, host: "smtps://mail.example.com:465", from: "…", to: ["…"] }
privacy: { store_body_prefix: true, include_ip: false, session_cookie: true, js_beacon: true }
```
`phantom --check config.yaml` validates; unknown keys are errors.

ADR-013 defines the rules below (SEC-11, SEC-12, SEC-13).

**Parse.** The file is UTF-8 and ≤ 64 KiB. It has no NUL byte, and it does not start with a byte order mark. It has no raw U+0085, U+2028 or U+2029 in its bytes, and no CR (0x0D) without an LF after it. The YAML parser reads each of them as a line break (ADR-013). A CR with an LF after it (CRLF) is a permitted line end. It contains exactly one YAML document. The loader rejects anchors, aliases, merge keys (`<<`), tags other than the core schema, duplicate keys, and nesting deeper than 8 levels. A boolean is `true` or `false` only. An integer is a decimal literal only. A duration is a Go duration string (for example `6h`). The loader does not expand `${…}` or other variables in values. A missing, empty, or unreadable file is an error. The sensor reads the config one time at start. SIGHUP and `POST /reload` reload the bundle, not the config.

**Environment overrides.** Precedence: default < file < environment. Each scalar leaf key has one variable name: `PHANTOM_` + the key path in upper case, with `.` changed to `_` (for example `PHANTOM_LIMITS_BODY_BYTES`, `PHANTOM_STORE_RETENTION_DAYS_IP`). The loader makes the names from its key table and compares them exactly. List keys (`acme.names`, `acme.ca_private`, `tls.certs`, `bundle.fetch_private`, `tlog.publish`, `alerts.sinks`, `alerts.sinks[].to`) have no override. The loader folds each variable name: it changes the full-width forms U+FF01–U+FF5E to ASCII and each letter to upper case. It removes the characters of the Unicode categories Cf, Cc, Mn and Me, the variation selectors and the other default-ignorable code points. It also removes the white space at the start. A variable whose folded name starts with `PHANTOM` is an error when its exact name is not in the key table. Thus `PHANTOMX`, `PHANTOM.X`, `phantom_listen_http`, `PHANTOMJS_BIN` and `PHANTOM` are errors, also when other software uses the variable. An override value goes through the same parse and bounds rules as a file value.

**Secrets.** A key that ends in `_env` holds the name of an environment variable, not a secret. The variable name must not start with `PHANTOM` (for example `PHANTOMTOKEN` is refused). At start and in `--check`, the variable must be set. A webhook `hmac_secret_env` value must be ≥ 32 bytes (SEC-06). No secret value, no htpasswd content, and no URL user information goes to `--check` output, an error message, or a log.

**Files.** The config file and the htpasswd file must be regular files after symlink resolution. They must not be writable by group or other. Their owner must be root or the user that runs the sensor. The htpasswd file must not be readable by other. Each directory above the htpasswd file, up to `/`, must be owned by root or the user that runs the sensor and must not be writable by group or other. This applies to the directories of the path as written, of each symlink on the way, and of the path after symlink resolution. There is no exception for a directory with the sticky bit (ADR-013). `acme.ca_root` and the `cert_file` and `key_file` of each `tls.certs` entry have the same rules as the htpasswd file, also for the directories. Each of these files has at most 64 KiB. A `key_file` is not readable by other (SEC-31, ADR-034).

The loader also refuses three cases that a plain open reads (ADR-013 amendment of 2026-11-01). Each refusal stops the start, also in `--check`:

- The path of the htpasswd file, or of a file with its rules, goes through more than 40 symlinks, also in its directories. The error says that the file cannot be resolved.
- The size of the config file in `fstat` is not the number of bytes that the read gives, for example `/proc/self/status` (size 0). The error says that the file changed during the read.
- A relative config path is read as the working directory, a `/` and the path, from `/`. Thus the loader refuses it when the user cannot search a parent directory of the working directory. It also refuses it when that full path is over the length limit of the kernel.

**Errors.** An error names the key path (for example `limits.body_bytes`) and its source (file line, or the environment variable name). An error for a `*_env` key names the key path and the file line only. It never shows the variable name or the variable value, because an operator can paste a secret in place of a name (SEC-13). An error shows a value only for a non-secret key, escaped (SEC-07) and cut to 64 bytes. The loader does not pass parser error text through unchanged.

**Bounds.** A value outside its range is an error. The loader never clamps a value.

| Key | Default | Rule |
|-----|---------|------|
| `listen.http`, `listen.https` | `:80`, `:443` | `host:port`, port 1–65535; the two addresses do not overlap. Two addresses overlap when they have the same port and one host is empty or a wildcard (`0.0.0.0`, `::`), one host is a name (the loader does not resolve names), or the two IP addresses are equal when their zones are removed (ADR-013) |
| `ops.listen` | `127.0.0.1:9443` | IP literal, loopback or private (RFC 1918, RFC 4193); not unspecified; not the same as a `listen` address (SEC-04) |
| `ops.basic_auth_htpasswd` | `/etc/phantom/htpasswd` | absolute path; file rules above |
| `acme.email` | — (required when `acme.names` is not empty) | one address; only printable ASCII characters 0x21–0x7E (thus no space, no control character, and no character above U+007E, for example U+00A0, U+202E or U+2028) (ADR-013) |
| `acme.ca` | `letsencrypt` | `letsencrypt`, `letsencrypt-staging`, or an `https` URL. The ACME client connects only to the host and port of this directory, also for a retry (SEC-21, ADR-025) |
| `acme.ca_private` | `[]` | 0–8 private entries for `acme.ca` (private lists, below); only with an `https` `acme.ca` (SEC-30, ADR-034) |
| `acme.ca_root` | `""` (system roots) | empty, or an absolute, clean path of a PEM file. The file has only `CERTIFICATE` blocks, at least one, and each is a CA certificate. Only whitespace is outside the blocks, and a block has no PEM header. File rules above; only with an `https` `acme.ca`. When set, the ACME client trusts only these roots (SEC-31, ADR-034) |
| `acme.names` | `[]` | 0–16 entries; no duplicate. With `tls.certs`, there are 1–16 decoy names in total, and a name is in one list only (ADR-034). Each entry is a DNS name in lower case, ≤ 253 bytes, with at least two labels; each label has 1–63 bytes of `a–z 0–9 -` and does not start or end with `-`. No wildcard, no IP literal, no trailing dot. The last label is not all digits (thus no legacy IPv4 form, for example `127.1`, `0x7f.1` or `192.168.1`). Not a name of the IANA special-use domain names registry or `internal`, and not a name below one of them. Exception: `internal` and a name below it are permitted when `acme.ca` is an `https` URL (ADR-034). The registry list (IANA, updated 2026-05-22): `alt`, `example`, `example.com`, `example.net`, `example.org`, `invalid`, `local`, `localhost`, `onion`, `test`, `home.arpa`, `6tisch.arpa`, `eap.arpa`, `eap-noob.arpa`, `ipv4only.arpa`, `resolver.arpa`, `service.arpa`, `10.in-addr.arpa`, `16.172.in-addr.arpa` to `31.172.in-addr.arpa`, `168.192.in-addr.arpa`, `254.169.in-addr.arpa`, `170.0.0.192.in-addr.arpa`, `171.0.0.192.in-addr.arpa`, `8.e.f.ip6.arpa`, `9.e.f.ip6.arpa`, `a.e.f.ip6.arpa`, `b.e.f.ip6.arpa`. A new name of the registry comes into this row through the spec loop. The listener gets certificates only for these names (SEC-21, ADR-025) |
| `tls.certs` | `[]` | 0–16 entries of `name`, `cert_file` and `key_file`. `name` has the rules of an `acme.names` entry, and `internal` or a name below it is permitted. `cert_file` and `key_file` are absolute, clean paths with the file rules above. At start, `cert_file` has only `CERTIFICATE` blocks, the leaf first. `key_file` has exactly one block, a private key that matches the leaf. In both files, only whitespace is outside the blocks, and a block has no PEM header. The leaf is valid for `name`, and the time is in its validity period. The leaf is not a CA certificate. Its key is RSA with 2048–4096 bits, ECDSA P-256 or P-384, or Ed25519. Else the sensor does not start, and the error names the key. `--check` runs the same checks. The sensor reads the files one time at start (SEC-31, ADR-034) |
| `acme.cache_dir` | `/var/lib/phantom/certs` | absolute, clean, no NUL; under `/var/lib/phantom` after symlink resolution; not `/var/lib/phantom` itself; in the path text, below `/var/lib/phantom`, each path part has only `A–Z a–z 0–9 . _ -`; not in or above `tlog.dir`, the directory of `bundle.path`, `keys/`, `checkpoints/` or `retired/`; not `checkpoint.state`, `checkpoint.state.tmp`, `writer.stop` or `store.lock`, and not in one of them; not `store.path` or `store.path` with `-wal`, `-shm`, `-journal`, `.new`, `.new-wal`, `.new-shm` or `.new-journal` added, and not in one of them. These compares ignore the case of the ASCII letters (for example `Keys/certs` or `WRITER.STOP` is refused). The loader checks the path text only; the listener checks the directories when it opens them (SEC-21, ADR-025) |
| `bundle.path` | `/var/lib/phantom/bundle/current.cbnd` | absolute, clean, no NUL; under `/var/lib/phantom` after symlink resolution; in the path text, below `/var/lib/phantom`, each path part has only `A–Z a–z 0–9 . _ -`; the file name ends in `.cbnd`, with at least one character before `.cbnd`; its directory is not `/var/lib/phantom` itself and is not in or above `tlog.dir`, `acme.cache_dir`, `keys/`, `checkpoints/` or `retired/`; its directory is not `checkpoint.state`, `checkpoint.state.tmp`, `writer.stop`, `store.lock`, `store.path`, or `store.path` with `-wal`, `-shm`, `-journal`, `.new`, `.new-wal`, `.new-shm` or `.new-journal` added, and is not in one of them; not `store.path`. These compares ignore the case of the ASCII letters (for example `Keys/x.cbnd` or `WRITER.STOP/x.cbnd` is refused, and `B/x.cbnd` is refused with a `store.path` of `b/x.cbnd`). The signature file has the same name with `.sig` in place of `.cbnd`. The config loader checks the path text only; the bundle loader checks the files when it opens them (SEC-23, ADR-027) |
| `tlog.dir` | `/var/lib/phantom/tlog` | absolute, clean, no NUL; under `/var/lib/phantom` after symlink resolution; not `/var/lib/phantom` itself; in the path text, below `/var/lib/phantom`, each path part has only `A–Z a–z 0–9 . _ -`; not in or above `acme.cache_dir`, the directory of `bundle.path`, `store.path`, `keys/`, `checkpoints/` or `retired/`; not `checkpoint.state`, `checkpoint.state.tmp`, `writer.stop` or `store.lock`, and not in one of them; not `store.path` with `-wal`, `-shm`, `-journal`, `.new`, `.new-wal`, `.new-shm` or `.new-journal` added, and not in one of them. These compares ignore the case of the ASCII letters (for example `/var/lib/phantom/Keys` is refused). The loader checks the path text only (ADR-013) |
| `store.path` | `/var/lib/phantom/events.db` | absolute, clean, no NUL; under `/var/lib/phantom` after symlink resolution; in the path text, below `/var/lib/phantom`, each path part has only `A–Z a–z 0–9 . _ -` (thus no `?`, `#` or `..`); not in `tlog.dir`, `acme.cache_dir`, the directory of `bundle.path`, `keys/`, `checkpoints/` or `retired/`; not `checkpoint.state`, `checkpoint.state.tmp`, `writer.stop` or `store.lock`, and not in one of them. These compares ignore the case of the ASCII letters (for example `Keys/events.db` is refused). The loader checks the path text only; the store checks the files when it opens them (SEC-20, ADR-022) |
| `bundle.fetch_url` | `""` (off) | empty, or an `https` URL whose path ends in `.cbnd`, with at least one character before `.cbnd` in its last part. The signature file is the same URL with `.sig` in place of that `.cbnd` (SEC-34, ADR-037) |
| `bundle.fetch_private` | `[]` | 0–8 private entries for `bundle.fetch_url` (private lists, below); an error when `bundle.fetch_url` is empty (SEC-30, ADR-034) |
| `bundle.fetch_interval` | `6h` | 15m–7d, also when `bundle.fetch_url` is empty |
| `limits.max_conns` | 2000 | 1–2000 (SEC-02) |
| `limits.body_bytes` | 65536 | 1–65536 (SEC-02) |
| `limits.header_bytes` | 16384 | 8192–16384 (SEC-02; the decoy listener answers 431 to a request head over this size; a pipelined request head is served only up to this size + 4096 bytes, SEC-22) |
| `limits.per_ip_rps` | 50 | 1–1000 |
| `limits.per_ip_burst` | 200 | `per_ip_rps`–5000 |
| `limits.queue_depth` | 4096 | 1–8192 (C2: queue memory stays in the 150 MB load budget, NFR-01) |
| `store.max_bytes` | 10737418240 | ≥ 268435456; the disk guard (NFR-04) is the upper control |
| `store.retention_days.ip` | 7 | 1–7 (C8) |
| `store.retention_days.raw` | 30 | 1–30 (C8) |
| `store.retention_days.events` | 90 | `raw`–90 (FR-11) |
| `tlog.origin` | — (required) | 1–128 bytes of `A–Z a–z 0–9 . _ / -` |
| `tlog.checkpoint_interval` | `1h` | 1m–24h |
| `tlog.publish` | — (required) | 1–4 entries (FR-09); `type: https-put`; `url` is `https`; `token_env` per the secrets rule; `private` has 0–8 private entries for this `url` (SEC-30) |
| `alerts.min_band` | `agent-likely` | `agent-likely` or `agent-confirmed` |
| `alerts.page_credentials` | `true` | boolean; `false` sends no alert for the use of a decoy credential from a page. The `callback` event stays. It has no effect on planted credentials (FR-20, ADR-048) |
| `alerts.sinks` | `[]` | 0–8 entries; `type` is `webhook`, `syslog`, or `smtp` |
| webhook sink | — | `url` is `https`; `hmac_secret_env` required (SEC-06); `private` has 0–8 private entries for this `url` (SEC-30) |
| syslog sink | — | `addr` is `tls://` + `host:port`, or `udp://` or `tcp://` + a loopback `host:port`. A loopback host is an IP literal in `127.0.0.0/8` or `::1` (for example `udp://127.0.0.1:514`, `tcp://[::1]:514`). A host name (also `localhost`) is not loopback: the loader does not resolve names. The egress guard permits only this address, port and protocol, and only for this sink (SEC-26). `private` has 0–8 private entries, only with `tls://` (SEC-30). |
| smtp sink | — | `host` is `smtp://` + `host:port` (STARTTLS required, no plain fallback) or `smtps://` + `host:port` (implicit TLS); `from` and 1–16 `to` addresses; each address has the character rule of `acme.email`; `private` has 0–8 private entries for this `host` (SEC-30) |
| `privacy.store_body_prefix` | `true` | boolean; the prefix size is 4 KB and is not a key (C8) |
| `privacy.include_ip` | `false` | boolean |
| `privacy.session_cookie` | `true` | boolean; `false` sets no session cookie and ignores each cookie, so each request gets the keyed session id. `false` is the stricter value (SEC-35, ADR-013, ADR-038) |
| `privacy.js_beacon` | `true` | boolean; `false` turns the JS beacon off. The beacon paths are then paths with no route: the 404 decoy for `GET` and `HEAD`, the fixed 405 page for each other method. No `beacon` event is made. `false` is the stricter value. `--check` prints the value (SEC-38, ADR-013, ADR-039) |

Every URL: no user information, no query (no `?`, also with an empty query), no fragment. A secret such as a token is thus never in a URL in the file (SEC-13). An IP-literal host of a URL or of a `host:port` endpoint must pass the egress address rule (SEC-26, ADR-030): an IPv4 address outside the special-purpose, private, shared, loopback, link-local, multicast and reserved ranges, or an IPv6 address in `2000::/3` outside `2001::/23`, `2001:db8::/32`, `2002::/16` and `3fff::/20`; an IPv4-mapped IPv6 address is checked as its IPv4 address, and a zone is refused. The one exception is the loopback host of a `udp://` or `tcp://` syslog sink. An IP-literal host in the private list of its item also passes, when it is not on the never-list (below). The loader does not resolve a host name; the egress guard checks each resolved address when the sensor connects (SEC-26). The set of `acme.ca`, `bundle.fetch_url`, `tlog.publish[].url`, and sink endpoints is the C4 outbound allow-list. Each entry of the set has the scheme of its value; an smtp sink has `smtp` or `smtps`. The loader gives this set to the egress test (T-S-08). A loopback sink endpoint is in the set, but it is not egress: traffic to it does not leave the host. Thus plain `udp://` and `tcp://` syslog to loopback agrees with the TLS rule of SEC-12; a local relay sends the messages on with TLS. The loader checks only the shape of an smtp value; the alert sinks enforce TLS at run time. No config value comes from request data (SEC-03).

**Private lists (SEC-30, ADR-034).** The keys `acme.ca_private`, `bundle.fetch_private`, `tlog.publish[].private` and `alerts.sinks[].private` each hold the private addresses that their item can reach. An entry is an IP address or a CIDR prefix, with no host name and no port; the port is the port of the item. An entry must be inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` or `fc00::/7`. The loader refuses each other entry. It also refuses an entry with a zone, an IPv4-mapped entry, a prefix with host bits that are not 0, and a duplicate entry. The never-list wins over an entry: `127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`, `224.0.0.0/4`, `ff00::/8`, `0.0.0.0` and `::`. The egress guard permits an address of a list only for the dialer of its item, on the port and protocol of that item. The list of one item never applies to another item. An item with no list keeps the rule of SEC-26. `--check` prints each entry with its key path.

## 5. Checkpoint (signed note)
```
phantom/<install_id>
<tree_size>
<base64 root hash>

— phantom/<install_id> <base64 sig>
```
Same format as Go sumdb notes so `note.Open` and existing witnesses work.

Rules (SEC-16, SEC-17, ADR-020):

- **Body.** Exactly three lines, each with a newline: the origin (`tlog.origin`), the tree size in decimal with no leading zero, and the root hash in standard base64 with padding. No extension lines and no timestamp. The time when the sensor signs is the `created_at` of the `checkpoint` row in the database. The writer stores that row before the note goes to the spool; `created_at` is the time when the writer stores the row. When the writer has stopped (it reports that it is not healthy) or there is no writer, the note goes to the spool with no row. There is no row for the size-0 note (ADR-022). This is the C2SP tlog-checkpoint format. `tlog.FormatTree` writes another first line, so the sensor does not use it.
- **Signature.** Ed25519 (note signature type 0x01). The key name is the origin. A note of the sensor has exactly one signature line, by the sensor key. A note with another signature line (a second signature of the same key, or a signature of another key) is an error. The origin of a log does not change after its first checkpoint.
- **Leaf.** The 32-byte event hash is the record data of a leaf. The leaf hash is SHA-256(0x00 ‖ event hash) (RFC 6962 §2.1). The root hash is the RFC 6962 root over these leaf hashes. Tiles have height 8.
- **Sign guard.** The sensor signs a new checkpoint only if the tree size changed and the new tree is consistent with the last checkpoint that it signed. Else it does not sign and reports the tlog as not healthy. The signer state is the last signed note, in the fixed file `checkpoint.state` below the state directory. When the sensor makes the key on the first start, it also writes a signed checkpoint of the empty tree (size 0) as the signer state. A key with no signer state is a fault. The sensor then does not sign, reports the tlog as not healthy, and makes no new state. The operator retires the instance (ADR-020) with `phantom key retire` (Retire, below). Then the operator sets a new `tlog.origin`. The next start makes a new key.
- **Retire (SEC-46, ADR-047).** `phantom key retire <config-path>` runs offline, as the owner of the state directory, under the store lock. It refuses with exit code 1 and changes nothing while a sensor runs. The old origin is `tlog.origin`. Three parts name an origin: the key name, `checkpoint.vkey` and the first line of `checkpoint.state`. Each part that is present must name the same origin. Else the refusal line tells the operator to set `tlog.origin` back to the old origin first. The check skips a part that is absent. The command first makes `retired/pending`. Then it adds the old origin to `retired/origins`, and then it writes `retired/pending/retire.txt`. Then it moves the database at `store.path` with its `-wal`, `-shm` and `-journal` files, `tlog.dir`, `checkpoints/`, `checkpoint.state`, `keys/checkpoint.vkey` and `writer.stop` into `retired/pending`. It removes `keys/checkpoint.key`. Before the removal, it writes the public key of the key to `retired/pending/keys/checkpoint.vkey` when that file is absent. If the write fails, it refuses and keeps the key. It keeps a file already at that target and does not compare it with the key. The install key and `store.lock` stay. Each move is a rename with no replace, then a `fsync` of both directories. At the end, `retired/pending` becomes `retired/<YYYY-MM-DD>`, or `retired/<YYYY-MM-DD>.<n>` when that name exists. A run after a crash completes the moves in `retired/pending`. It syncs the directories of each done move again. It takes the move list from the config again, not from `retire.txt`. The command prints the old origin, the retired public key or "absent", and each moved entry. It also prints the instruction to set a new `tlog.origin`, and the date to delete the retired database: 7 days after the retire. A start refuses with a fixed line while `retired/pending` exists, or when `tlog.origin` is a line of `retired/origins`.
- **State files.** The sensor opens `/var/lib/phantom` one time as an `os.Root`. Tiles, the tree head, the signer state, `keys/` and `checkpoints/` open through it and do not follow a symlink out of it. File names come from integers or fixed names. A tile or tree-head file is a regular file that the sensor user owns. A tile or tree-head name that is a symlink is refused, also when the symlink points into the state directory.
- **Signing key.** `keys/checkpoint.key`: the `note` signer key text, a regular file with one link, owned by the sensor user, mode 0600, ≤ 1 KiB. `keys/checkpoint.vkey`: the public key text. The sensor derives this text from the key and logs it; it never logs the bytes of the file. It writes the file with create-exclusive and mode 0600, on the first start and again when the file is missing, and the write never follows or replaces an existing entry. An existing `checkpoint.vkey` on the first start is an error. The sensor reads an existing file only as a regular file (not a symlink) of ≤ 1 KiB; when it cannot read the file, or the text differs from the derived text, it logs a fixed warning. `keys/`: a real directory, not a symlink, owned by the sensor user, with no group or other permission bit; the sensor makes it with mode 0700. A `keys/` that breaks a rule stops the signer. The sensor makes the key only on the first start. A first start has no key file, no signer state, no entry in `checkpoints/` and no leaves. Its store has no checkpoint row and no `event` row with a leaf index. A store entry at `store.path` whose store does not open is not a first start. A start that cannot examine one of these is not a first start either. A missing key on a start that is not a first start stops the signer, and the sensor makes no key. The key never goes to a log, an error, or `--check` output.
- **Publish.** Each signed note is a file `checkpoints/<tree size>.note`. The spool holds at most 1025 notes; when it is full, the oldest note is deleted and counted as skipped. For each `tlog.publish` target, the publisher sends the notes in increasing tree size: an HTTPS `PUT` of the note to `url`, with `Authorization: Bearer <token>` from `token_env`. A 2xx response is a success; any other result, a redirect, or a timeout is a failure. The publisher follows no redirect, uses no proxy from the environment, and verifies TLS. It connects only to a resolved address that the egress guard permits, with the `private` list of that target (SEC-26, SEC-30, ADR-030, ADR-034). Each publish has a timeout of 30 s and reads ≤ 4 KiB of the response. After a failure, the next try waits with backoff from 30 s up to a cap, the smaller of `tlog.checkpoint_interval` and 1 h. The jitter applies before the cap, so a wait is at most the cap. The token, the URL and the response text never go to a log.

## 6. Alert payload (webhook)
```json
{ "v":1, "kind":"band", "sensor":"<install_id>", "session":"…", "band":"agent-confirmed", "score":92, "family":"…",
  "signals":{"ja4":"…","h2":"…","hdr":"…","beacon":false,"cadence_ms_p50":140},
  "trap":{"id":"t-…","surface":"path","instruction_class":"…","reference_seed":true,"note":"reference seed: no C6 strength"},
  "evidence":{"event_id":123,"hash":"…","leaf_index":98765,"tree_size":98800,"proof":["…"],"checkpoint_pending":true},
  "ip_hmac":"…", "ip": "<only if within 7d and privacy.include_ip=true>", "ts":"…" }
```
Headers: `X-Phantom-Signature: sha256=<hmac>`, `X-Phantom-Sensor`.
`trap.reference_seed` and `trap.note` are only in the alert of a callback with a token of a reference bundle. Then `reference_seed` is `true`, and `note` is the fixed text "reference seed: no C6 strength". In other alerts, both members are absent (ADR-036, ADR-042).
Syslog: RFC 5424, structured-data `[phantom@0 session="…" band="…" trap="…" leaf="…" reference_seed="true"]`. The parameter `reference_seed` follows the rule of `trap.reference_seed`.
SMTP: the mail of such an alert has the line `reference seed: no C6 strength`.

**Credential use (FR-20, ADR-048).** `kind` is `band` or `credential_used`. A `credential_used` alert does not depend on the band or on `alerts.min_band`. Its `band` and `score` are the values of the session at that time. It has two more members:
```json
"credential":{"source":"page","surface":"authorization","issued_session":"…","stale":true},
"credential_note":"a decoy credential was used; this does not show who used it"
```
- `source` is `page` or `planted`. `surface` is `path`, `query`, `header`, `authorization`, `body` or `form`.
- `issued_session` is only for `page`, when the `token` row gives the session. `stale` is present only when it is true.
- `planted` comes after v1 (FR-21). It has `id` and `label` in place of `issued_session`, and the alert has no `trap`. An unknown entry has neither.
- **Limits.** One client key gives at most one `page` alert in 24 h. One list entry gives at most one `planted` alert in 24 h. Each sink has 10 `page` alerts a minute and 10 `planted` alerts a minute. Both are separate from the budget of band alerts. The summary alert counts the alerts over a budget.
- No member holds a user name, a password, a key or a header value from a request (SEC-47).
- Syslog: the structured data has `kind`, and for a credential use also `credential`, `credential_surface`, `credential_id` and `credential_label`, with the same rules. The message has the fixed text of `credential_note`.
- SMTP: the mail has one line for each of these members, and the fixed text.

## 7. Verifier (`phantom-verify`)

```
phantom-verify --key <vkey file> --checkpoint <note file>
              [--event <event file> --proof <proof file>]
              [--prior <note file>] [--consistency <proof file>]…
              [--state <dir>]
```

Rules (SEC-18, ADR-021, ADR-024):

- **Key.** `--key` is required. The file holds the `note` verifier key text (`keys/checkpoint.vkey` of the sensor). The key name is the origin. The verifier never takes a key or an origin from another input.
- **Checkpoint.** Each note is parsed with the strict parser of 04 §5: ≤ 1 KiB, three body lines, exactly one signature line, origin equal to the key name. A note with more than one signature line is refused.
- **Event.** ≤ `MaxRecordBytes` (24 KiB). The hash is SHA-256 of the received bytes. The bytes must be equal to their RFC 8785 form. Without `--event`, the verifier checks only the checkpoint and its consistency.
- **Inclusion proof file.** One JSON object, ≤ 16 KiB, no duplicate or unknown members:
  ```json
  { "index": 98765, "tree_size": 98800, "hashes": ["<base64>", "…"],
    "root": "<base64>", "consistency": ["<base64>", "…"] }
  ```
  `hashes` is the inclusion proof at `tree_size` (≤ 48 hashes). If `tree_size` is equal to the checkpoint size, `root` and `consistency` are absent. If `tree_size` is smaller, `root` is the root at `tree_size` and `consistency` is the proof from `tree_size` to the checkpoint size (≤ 96 hashes). A larger `tree_size` is refused.
- **Consistency proof file.** `{ "old_size": 98800, "new_size": 99000, "hashes": ["<base64>", "…"] }`, with the same parse rules, ≤ 96 hashes. The verifier uses the file whose sizes match the check that it must do.
- **Hashes and sizes.** Each hash is canonical standard base64 of 32 bytes. Each size is an integer from 0 to 2^48.
- **State.** The state of a key is the last accepted signed note, in the file `<key hash>.note` in the state directory. The key hash is the 8 hexadecimal digits of the verifier key. The default directory is `phantom-verify` in the user state directory (`$XDG_STATE_HOME`, else `~/.local/state`). The verifier makes a missing directory with mode 0700. The directory opens as an `os.Root`; the file has mode 0600, has one link, and is written with a temporary file, `fsync`, and `rename`. An existing state directory or state file that has a group or other permission bit, or that a user other than the user of the run owns, is a state fault (exit 2), and the state does not change. A state file with a second hard link is also a state fault. The verifier checks the directory before it takes the lock. A run holds an exclusive lock (`flock`) on the state directory from the load of the state to the rename, so two runs at the same time cannot move the state back to an older checkpoint. If another run holds the lock, the verifier waits for at most 30 s. Then it stops with exit 2 and the fixed text "state fault: another run holds the state lock". No input changes this limit. The kernel releases the lock when the process ends. The verifier reads the state again before the rename and refuses the write if the state changed. If the directory sync after the rename fails, the verifier stops with exit 2 and prints nothing to stdout. It prints the state line to stderr, then the fixed text "state fault: the state was written, but the directory sync failed". A state that does not parse with the key is a fault (exit 2); the verifier does not replace it.
- **Platform.** `phantom-verify` is supported on Linux. On macOS, the state directory must have no extended ACL (`ls -le` shows none). The verifier does not read ACLs: it checks only the permission bits and the owner.
- **Consistency.** For a prior checkpoint (`--prior`) and for the state, with size S, and the checkpoint with size N: N > S needs a proof from S to N; N = S needs the same root; N < S needs a proof from N to S. Size 0 needs no proof, and its root must be the root of the empty tree. Sizes do not have to be adjacent. Only N > S against the state changes the state. The state changes when the checkpoint is accepted, also when the event check fails. With no state, the checkpoint becomes the state, and the output says that no earlier checkpoint was known.
- **Network.** The verifier opens no network connection.
- **Output.** On success, the verifier prints the origin, the size and the root of the checkpoint, the event hash, the leaf index, and each proof hash in base64. Text from the input is printed with each control character, bidirectional format character and invalid byte escaped. Error text is fixed and holds no input bytes.
- **Exit codes.** 0: verified. 1: not verified (hash, signature, proof, or consistency). A consistency failure between two signed checkpoints (`--prior` or the state) is reported as "not consistent: a fork of the log, or a bad consistency proof". A consistency failure in an inclusion proof file (a proof at a smaller size) is a bad proof, not a fork: the root at the proof size comes from the proof file, which has no signature. 2: usage error, input error, state fault, output error, or internal error.
