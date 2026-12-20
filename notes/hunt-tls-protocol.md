# Hygiene hunt: tls-protocol

Scope: `crates/straumr-tls/src/tls/` except `pki/`, plus `src/stream.rs`,
`src/stream/asynchronous.rs`, `src/connector.rs`, `src/lib.rs`, `Cargo.toml`,
`tests/drivers.rs`, `tests/openssl.rs`, `tests/ureq_projects.rs`.
I read the code only. I built and ran nothing. Line numbers are as of this reading.

Existing enforcement: `brokkr.toml` has a single `[[check]]` lane, every crate
with every feature on, plus `parallel`. `docs/check-time.md` keeps that lane
short. No text or lint rules exist today, so every "enforce by" below would be
new machinery. Two kinds of check are cheap here: a `#[test]` that asserts
relationships between constants, and a grep-style rule over `src/`.

---

## 1. One value, one owner

**1.1 The maximum ticket lifetime (7 days) is spelled in five places.**
- `conn/server.rs:660`: `const MAX: u32 = 7 * 24 * 60 * 60;` (TLS 1.3 server clamp)
- `conn/server12.rs:443`: the same local `const MAX` (TLS 1.2 server clamp)
- `conn/client.rs:941`: `const MAX_LIFETIME` (client rejects an NST over this)
- `conn/client.rs:1298`: literal `604800`
- `connection.rs:154`: literal `604800` in `ResumptionSession::valid`

The TLS 1.2 values have already diverged. `server12.rs:443` lets a 1.2 server
issue tickets valid for 7 days. The 1.2 client throws them away after 24 h:
`client12.rs:433` `age >= 86400`, again at `connection.rs:153` `86400`. That
may be a deliberate client policy, but nothing says so, and the two sides of
one library disagree about the same ticket. Fix: put
`TICKET_LIFETIME_MAX_13` and `SESSION_LIFETIME_MAX_12` in one module
(`conn/common.rs` or a new `tls/limits.rs`). Each comes with a doc saying
whether 1.2 servers should clamp to the client's cap. Enforce with a text rule
that bans `604800`, `86400` and `24 * 60 * 60` in `src/tls/`.

**1.2 The session ticket size has two owners that disagree.** The server will
issue up to `MAX_NST_TICKET_LEN = u16::MAX` (`conn/server.rs:3844`). The client
silently drops anything over `MAX_SESSION_TICKET_LEN = 16 KiB`
(`conn/client.rs:85`, read at `client.rs:1303,1346,2130` and
`client12.rs:440,2668`). A straumr server whose ticket grows past 16 KiB (for
example a large client chain carried in the ticket under mTLS, see
`ticket12.rs:118` `MAX_CLIENT_LEAF_LEN = u16::MAX`) is never resumed by a
straumr client. Nothing reports it. Enforce with a const assertion
`MAX_NST_TICKET_LEN <= MAX_SESSION_TICKET_LEN`, or one shared constant.

**1.3 `2^14`, the maximum plaintext fragment, has one named owner and is
ignored at about ten sites.** `codec/record.rs:16` defines
`MAX_PLAINTEXT_FRAGMENT`. These sites spell the number out instead:
- `conn/client12.rs:606`: `const PROTOCOL_MAX: usize = 1 << 14`, a local duplicate
- `conn/common.rs:611`: `fragment.len() > (1 << 14)`
- `crypto/aead.rs:288`: `(1 << 14) + 1`, which is really `RECORD_SIZE_LIMIT_MAX`, already defined in `codec/extension.rs:271`
- `src/stream.rs:171,215`: `16384` (the read buffer, and the write chunk cap)
- `src/stream/asynchronous.rs:177,257,310`: `16384`
- `conn/stream.rs:131`: `16 * 1024 + 512`, a fourth buffer-size variant

Each driver chooses its read buffer size and write chunk on its own. Fix:
export `MAX_PLAINTEXT_FRAGMENT` (and `MAX_FRAGMENT` for the read buffer, so one
`read` can hold a whole record) to the drivers. Enforce with a text rule
banning `1 << 14`, `16384` and `16 * 1024` outside `codec/record.rs`.

**1.4 `TLS_FALLBACK_SCSV` (0x5600) is named in `client12.rs:375` and spelled
as a literal at `server12.rs:1350` and `server.rs:1825`.** The extension code
`0x002a` is named `EARLY_DATA` in `codec/primitives.rs:266` and spelled out at
`client.rs:948`. Fix: use the named constant. Enforce with a text rule that
flags a hex literal equal to a named codepoint, which is easy to generate from
the `primitives.rs` tables.

**1.5 The version-spanning rule is restated.** The test
`max_version == TLSv1_3 && min_version != TLSv1_3` is written out separately
in `Connection::client` (`connection.rs:850`), `Connection::server`
(`connection.rs:925`) and `tls13_client_config` (`connection.rs:2098`:
`offer_tls12 = min_version != TLSv1_3`). Fix: add a
`Config::version_plan() -> Plan` that `check_versions` also produces, so the
rule lives in one place.

**1.6 The `Connection { .. }` literal is built five times** in
`connection.rs:864-993`, each with the same `signer`, `active_sign: None`,
`aborted: false`, `heard: false` and so on. A new field has to be added at
five sites. Fix: one constructor.

**1.7 The architecture list in `keylog.rs:o_nofollow` is written twice:**
once as positive `any(...)` lists (lines 297-331) and once as their negation
(333-355). Add an arch to one list and forget the other, and the build either
fails with a type error or yields two `Some` blocks. Fix: a `cfg_if`-style
match with a single fallback arm.

**1.8 The resolution rule for `STRAUMR_TEST_ROOT` is copied at five sites.**
They are `keylog.rs:478,575,618`, `tests/openssl.rs:48` and
`src/wycheproof/common.rs:154`, each
`var_os(..).unwrap_or_else(|| CARGO_MANIFEST_DIR)`. The meaning has already
split:
- wycheproof treats the value as the crate directory and joins `testdata/...`.
- keylog and openssl join `../../target` to it, so they assume the value is a
  crate directory exactly two levels below a writable `target/`.

An empty value becomes a cwd-relative path at every site. `CPU.md:62` is the
only place that documents the variable, and only incidentally. Fix: one
`test_root()` helper in a dev-only support module. It should reject an empty
value, and it should return separate `fixtures()` and `scratch()` paths
instead of making every caller append `../../target`. Enforce with a text rule
that allows `STRAUMR_TEST_ROOT` in exactly one file.

**1.9 The ALPN `http/1.1` in `connector.rs:95` is hard-coded,** and it is the
right value for ureq. A second copy sits in `tests/openssl.rs:84,145`, which
is fine. Noted only because the connector gives no way to offer `h2`.

## 2. Values nobody can find, change, or trust

**2.1 Nothing lists this scope's tunables.** Limits are module-local `const`s
spread over eight files, often next to the first site that needed them:
- `MAX_QUIET` (1 MiB, `stream.rs:13`)
- `MAX_HS_PEEK` (64 KiB, `connection.rs:347`)
- `MAX_HANDSHAKE_REASSEMBLY` (128 KiB, `common.rs:29`)
- `MAX_CONSECUTIVE_KEY_UPDATES` (64): defined in `client.rs:67` but imported by `server.rs:49`, so the server's limit lives in the client file
- `MAX_HRR_COOKIE_LEN`, `MAX_OFFERED_EXTERNAL_PSKS`, `MAX_PSK_IDENTITIES`, `MAX_EXTENSIONS`
- `MIN_SKIP_EARLY_DATA_BUDGET`, `SKIP_EARLY_DATA_OVERHEAD`
- `REPLAY_WINDOW_*`, `MAX_TICKET_AGE_DEVIATION_MS`
- the PSK length bounds in `psk.rs`

`ReceiveBudget` (`common.rs:42,55,63`) has three unnamed literals: `1024`
control messages, `32` empty records, and `4 * 1024 * 1024` pending plaintext.
The test at `conn/mod.rs:10436` copies the last one by hand. Fix: one
`tls/limits.rs` holding every peer-facing bound, each documented, with the
const-assert relationships from 1.2 kept beside them. Enforce with a
structural rule: no `const MAX_*` or `MIN_*` in `src/tls/conn/**` outside
`limits.rs`.

**2.2 Overlapping "the peer sends nothing useful" policies, at three layers
with three units:**
- the driver counts bytes: `MAX_QUIET`, 1 MiB, `stream.rs:73`
- the core counts messages: `ReceiveBudget::control`, 1024
- the engines count KeyUpdates: 64

None references the others. Which one fires first depends on record sizes. A
reader of `stream.rs` cannot tell that the core already bounds this. Fix:
decide on one owner, which is the sans-IO core, since every driver and every
downstream crate benefits. Then delete `MAX_QUIET`, or document why the driver
needs its own.

**2.3 Configuration is validated per connection, not at `build()`.**
`ConfigBuilder::build` (`config.rs:1115`) returns `Config` with no checks.
These invalid states surface only on the first
`Connection::client`/`Connection::server`:
- `min > max` (`check_versions`)
- a cipher restriction that matches nothing (`NoUsableCipherSuites`)
- a server without identity (`InappropriateState`, `connection.rs:912`)
- platform verifier combined with roots or CRLs or a verification time (`InappropriateState`, `connection.rs:259`)
- a missing RNG (`MissingEntropySource`)

On a server that means the first accepted client, possibly hours after boot.
Worse, each connection repeats the whole translation from public `Config` to
internal `ClientConfig`/`ClientConfig12`/`ServerConfig`/`ServerConfig12`
(`connection.rs:2035-2587`), including `config.clone()` (`connection.rs:837`,
`965`). `Config` also has `pub` fields and `#[non_exhaustive]`, so a caller can
change a field after `build()` and skip any check `build` might have done.
Fix: `build() -> Result<Config, ConfigError>` does the validation and the
translation once, holding the internal configs behind an `Arc`. The fields
become private. Enforce with the type: a `Config` that exists is valid.

**2.4 Knobs with no injection point.**
- `ReplayWindow::with_capacity` is `#[allow(dead_code)] // not yet surfaced`
  (`server.rs:131`). The public `ReplayWindow` can only take the default
  16 Ki capacity.
- The server ticket lifetime (`server.rs:658`, `server12.rs:441`, both
  `#[allow(dead_code)]`) cannot be set from `Config`. It stays at the default
  of two hours (doc at `server.rs:262`).
- `REPLAY_WINDOW_RETENTION_MS` and `MAX_TICKET_AGE_DEVIATION_MS` are fixed.

Tests that need expiry use `check_and_insert_at` (private) or real time.

**2.5 The ticket clock is ambient and cannot be injected.** `Config` says so
itself at `config.rs:223`: "Ticket lifetimes always use the live system
clock." See 6.1.

## 3. One channel, one implementation

**3.1 No diagnostics exist in this scope: no `log`, no `tracing`, nothing.**
That fits a sans-IO library, but it means significant events are invisible:
- a dropped resumption session (`prepare_client` sets `cfg.resumption = None`
  silently at `connection.rs:272,281`, for any of about six reasons)
- a discarded oversized ticket (1.2)
- 0-RTT refused because the replay window is full (`server.rs:164`, the exact
  attack the doc warns about)
- a keylog write failure (`keylog.rs:91`)
- the 1.3-to-1.2 downgrade decision of `ClientTlsAuto`

The operator sees only a full handshake where they expected resumption. Fix:
an optional event sink on `Config` (like `key_log`, e.g.
`Arc<dyn TlsEvents>`) with typed events such as `ResumptionSkipped{reason}`
and `ReplayWindowFull`. Enforce with the type: an enum of reasons, so a new
drop site must pick one.

**3.2 Stray `eprintln!` in the test driver** (`tests/openssl.rs:45`). It is
harmless, but it is the only output channel in scope.

## 4. Errors

**4.1 Panics on caller-controlled input.**
- `conn/client.rs:1512`: `.expect("locally configured ClientHello exceeds the
  TLS wire limits")`. The comment argues a peer cannot drive this, but the
  caller can. Long ALPN lists, many external PSKs, a large resumption ticket,
  or long `key_shares` can push ClientHello vectors past u16 limits. That is a
  panic inside `Connection::client` on configuration the public API accepts.
  It should be `Result`.
- `conn/client12.rs:911`: `.expect("ClientHello encodes")`, same class.
- `keylog.rs:82`, test-only, fine. But `conn/server.rs:152`:
  `.lock().expect("replay window poisoned")` panics every later handshake in
  the process once any thread panicked while holding the lock. `keylog.rs:91`
  goes the other way and silently stops logging forever on poison. The two
  disagree on poisoning policy, and both are wrong: use
  `unwrap_or_else(PoisonError::into_inner)`, as `asynchronous.rs:97` already
  does.
- `connector.rs:147,158,165`: `Mutex::get_mut().unwrap()` panics on poison.
  Map it to an `io::Error` instead.

**4.2 Errors that shed their subject.** `Error::InappropriateState`
("operation not valid in this state", `error.rs:333`) is returned for at least:
- a server with no identity
- a platform verifier mixed with other trust inputs
- an aborted connection
- a missing signer
- dozens of protocol-state violations

It appears about 200 times across scope. An operator who misconfigures a
server gets a sentence that names neither the field nor the conflict. `Decode`
is similarly overloaded, including for a client that sees an NST lifetime over
7 days (`client.rs:943`, which is really `IllegalParameter`). Fix: a separate
`ConfigError` enum for build-time problems (pairs with 2.3), and reserve
`InappropriateState` for API misuse at run time.

**4.3 The connector drops the host.** `connector.rs:111`
(`Connection::client(..).map_err(invalid)`) and `stream::invalid` wrap the TLS
error in `io::ErrorKind::InvalidData` with no server name. Through ureq, a
certificate rejection reaches the user as "InvalidData: certificate name
mismatch" with no hostname. Fix: wrap it with the host from `d.uri`.

**4.4 Close_notify policy differs between drivers.**
- Blocking `Read::read` (`stream.rs:229-231`) answers a received close_notify
  with `self.close()?` on every version. If the peer has already gone, the
  write fails and `read` returns an error instead of EOF.
- The async `poll_plain` (`asynchronous.rs:286`) closes only on TLS 1.2 and
  returns `Ok` regardless.
- `writable()` (`stream.rs:141`) tests `!= TLSv1_3`. The async read path tests
  `== TLSv1_2`. They differ when the version is `None`.

Fix: one `fn on_peer_close(&mut self) -> CloseAction` in the shared
`TlsStream` impl. Enforce with a test that runs the same close scenario
through both drivers. `tests/drivers.rs` is the place for it.

**4.5 Keylog errors are deliberately swallowed** (`keylog.rs:89-93`). That is
defensible, but with 3.1 missing, a keylog that stopped working looks the
same as one that was never configured.

## 5. Policy invented per call site

**5.1 The TLS 1.2 engines re-implement the record and handshake layer.** The
TLS 1.3 client and server share `ConnectionCore` (`common.rs`, `client.rs:692`,
`server.rs:901`). `ClientConnection12` and `ServerConnection12` each carry
their own `hs_pending`, `budget`, reassembly bound check
(`client12.rs:1825`, `server12.rs:1281`, against `common.rs:446`), and
`read_tls`/`write_tls`/`process_new_packets`. `client12.rs` initialises all
these fields twice in two constructors (`:974`, `:1118`). Every
record-layer hardening has to be landed three times. The tests show it already
was, more than once: `server12.rs:2806`, `client12.rs:3020` and
`common.rs:993` each test the same bound. I recommend a rewrite: one record
and handshake-reassembly core that is version-parameterised, with the four
engines as handshake state machines over it. That is a large but mechanical
change with high payoff.

**5.2 Engine state is held in `Option` fields plus `expect("suite set")`.**
These are invariants upheld by call order. There are roughly 40 such sites in
production code: `server.rs:1642,3027,3106`, `server12.rs:1888-2408`,
`client.rs:3090-3491` and `client12.rs:2241-2705` all repeat
`self.suite.expect("suite set")`, `self.master.expect("master set")` and
`server_random.expect`. A reordering refactor turns any of them into a panic
a peer can trigger. Fix: typestate. Each `State` variant carries the data that
exists in that state (`State::KeysDerived{suite, master, randoms}`), so the
`expect` cannot be written. Enforce with a text rule banning
`.expect("... set")` in `conn/`.

**5.3 Validation of unknown values off the wire is decided per site.**
- `handover.rs` has a strict policy: unknown tag means `Decode`.
- `F_KNOWN` masks bit 6 "belonged to v1" (`handover.rs:102-103`), even though
  v1 is rejected outright (doc line 30). That makes it a dead compatibility
  carve-out. Also, the line 59 comment ("keep accepting every older version")
  contradicts line 30.

**5.4 Two "poll at most 32 times then self-wake" budgets**
(`asynchronous.rs:130,273`) are unnamed copies of one fairness policy.

## 6. Ambient dependencies

**6.1 The wall clock is read directly from five production functions:**
- `connection.rs:142` `clock()`
- `conn/client.rs:584` `system_now()`
- `conn/client12.rs:670` `system_now()`, a verbatim copy of the previous one
- `conn/server.rs:146` `Instant::now()` for the replay window
- `keylog.rs:247`, for the probe name

Meanwhile `Config::verification_time` lets a caller inject time for
certificates only. In one handshake, certificate validity, ticket age and
replay expiry can therefore be judged against different clocks. A test that
pins `verification_time` still gets live ticket expiry (see the workaround at
`conn/mod.rs:2449` and `client12.rs:3676`). A sans-IO engine that takes
entropy as input (`connection.rs:26`) should take time the same way. Fix: a
`Clock` trait on `Config` (`fn unix_secs()`, `fn monotonic()`) and one
default. Enforce with a text rule banning `SystemTime::now` and
`Instant::now` in `src/tls/**` outside the default `Clock`.

**6.2 Randomness is mostly injected, which is good, with exceptions.**
- `signer.rs:317,327`: `LocalSigner` draws RSA-PSS salts from `OsRng`
  directly, which bypasses `Config::rng`, the HSM/TPM source the docs promise
  covers "RSA-PSS salts" (`config.rs:384`).
- `keylog.rs` uses pid + nanos + a static counter for the probe name.

**6.3 The environment: `std::env::temp_dir()`** (`keylog.rs:228`) is a
production fallback that reads `TMPDIR`. See 11.2.

## 7. Shared state and locking

**7.1 `ReplayWindow` is an `Arc<Mutex<..>>` shared across connections.**
- The binder is stored twice per entry (`seen: HashSet<Vec<u8>>` plus
  `order: VecDeque<(Vec<u8>, Instant)>`), which doubles the "few megabytes"
  the doc promises.
- The lock poisoning panic is covered in 4.1.
- The doc says one window "should be shared across all `ServerConfig`s in the
  same process" (`server.rs:273`). Nothing enforces it: two `Config`s built
  separately get independent windows, and a replay across them succeeds. Make
  the window a process-wide default, or make the doc into a type that forces
  the choice.

**7.2 `off_thread` (`asynchronous.rs:88`) spawns a new OS thread for every
handshake read** while the verifier blocks. Cancelling the future does not end
the thread (documented). Under load on Windows `SystemTrust`, that is
unbounded threads: one per in-flight flight per connection, with no pool and
no cap.

**7.3 `TlsStream`'s `failed` flag is safe only by call order.** `feed` sets
`failed = true` before `conn.feed` and clears it after, and `receive` clears
it again (`stream.rs:91-93,188`). This works today because each early return
leaves it set. A `?` added between those lines silently changes it. A guard
type would make it structural.

**7.4 `WantSigner(None)` spins.** `stream.rs:157` calls
`std::thread::yield_now()` in a hot loop, and `asynchronous.rs:165` does
`yield_now().await` in a loop. A signer with no readiness fd costs a full
core for the length of the signature, which can be seconds on an HSM.

## 8. Unbounded growth

- **8.1** The threads in 7.2.
- **8.2** Neither `Connection::send` nor the peer-induced output (KeyUpdate
  replies, alerts) bounds the outbound queue when the caller does not `pop`.
  The caller controls this, so it matters less, but the drivers' behaviour
  under a stalled writer depends on `poll_send` draining first
  (`asynchronous.rs:309`). The blocking driver flushes on every write, so that
  path is fine.
- **8.3** `handshake_off_thread` allocates a fresh `vec![0; 16384]` on every
  poll, not only on every read (`asynchronous.rs:177`). It is churn, not
  growth.
- **8.4** Each `Connection` holds a full `Config` clone: `ServerConnectionAuto`
  holds `config: Option<Config>` and `ClientConnectionAuto` holds
  `config: Config` (`connection.rs:859,965`). That includes the
  `RootCertStore` and `Secret32` ticket key. Per-connection memory therefore
  scales with the size of the trust store, unless `RootCertStore` is
  `Arc`-backed internally (that is in pki's scope, so I did not check).
  Pairs with 2.3.

## 9. Secrets in diagnostic output

- `ExportedState`, `Secret32`, `ExternalPsk`, `StoredSession` and
  `StoredSession12` have redacting `Debug` impls or none. `TlsStream`'s and
  `TlsConnector`'s `Debug` impls are opaque. I found no leak.
- 9.1: `Config` is `Clone` and carries `ticket_key: Option<Secret32>`. Every
  connection clones it (8.4), so the live copies of the ticket key multiply
  with connection count. Each is zeroized on drop, but the attack surface for
  a memory disclosure grows.
- 9.2: the keylog writes secrets by design. Its file hardening is careful.

## 10. Code that is no longer load-bearing

**10.1 The `no_std` build no longer exists.** `lib.rs:2` declares `#![no_std]`
but `lib.rs:7` has an unconditional `extern crate std`, and `Cargo.toml` has
no `std` feature. Still, about 20 doc sites describe `no_std` behaviour
(`config.rs:731,957`, `client12.rs:103,669,2218,2332,3475`,
`signer.rs:7,28,268`). The giveaway is the intra-doc link shims
`#[cfg_attr(not(all()), doc = "", doc = "[..]: crate#no_std")]`:
`not(all())` is always false, so these attributes never apply
(`config.rs:398,559,720,781,960,1091`, `connection.rs:90`,
`signer.rs:51,75`). Likewise `#[cfg_attr(not(any()), allow(...))]` is always
true (`server.rs:1155,1161,2403`, `codec/handshake.rs:52,57,69`,
`codec/primitives.rs`) and is a disguised unconditional allow. `all()` in
`cfg_attr(all(), ..)` (`config.rs:397`) and `#[cfg(all())]` in the doctest
(`connection.rs:1031`) are also no-ops. Evidence: these tokens are constant by
definition. Enforce with a text rule banning `not(all())`, `not(any())` and
`cfg(all())`.

**10.2 The DTLS and QUIC remnants.**
- `ProtocolVersion::{DTLSv1_0, DTLSv1_2, DTLSv1_3}` (`version.rs:17-22`): the
  module doc says "Connections accept only TLS 1.2 and TLS 1.3".
- `Error::TooManyConnectionIdsRequested` (`error.rs:288`).
- `handshake::REQUEST_CONNECTION_ID`/`NEW_CONNECTION_ID`.
- The DTLS rank arms at `config.rs:681-683`.
- Comments such as "Refill DTLS pending queue" (`connection.rs:1010`) and
  "DTLS: any pending datagram" (`:1976`).
- "TLS / DTLS" in `keylog.rs:1`, and "(D)TLS" in `Config` docs.
- `SigningKey::to_server_key_13`, whose doc claims "the DTLS 1.3 server
  builder" calls it (`config.rs:1126`).
- `[`QuicConfig`]: crate` (`secret.rs:33`).

Evidence: no DTLS engine exists in `Engine` (`connection.rs:320`), and the
version check rejects these versions. Because `ProtocolVersion` is public, a
caller can still set `max_version = DTLSv1_3` and get `UnsupportedVersion` at
connection time.

**10.3 The `client` and `server` features gate almost nothing.** They gate
exactly three items (`connection.rs:834,904,1410`) and `tests/openssl.rs:1`.
All engine code compiles either way (`lib.rs:22` blanket-allows the resulting
dead code). The single `brokkr` lane enables every feature, so no build ever
has them off. Either make them gate the engines, or delete them. The same
holds for any `cfg(not(feature = ..))` branch in scope, e.g. `connector.rs:102`
`not(feature = "webpki-roots")`, which no lane compiles.

**10.4 Module-wide `#![allow(dead_code, unreachable_pub)]`** on
`conn/client.rs:4`, `conn/client12.rs:1`, `conn/stream.rs:1` and
`codec/handshake12.rs:13`, plus `lib.rs:22` over all of `tls`. They hide
dead production items, for example:
- `conn/stream.rs` (the `ConnectionIo` trait and `Stream`, a second blocking
  driver) is used only by its own tests. Its production impls in
  `client12.rs:2853` and `server12.rs:2577` exist only to feed them. It is
  superseded by `src/stream.rs::TlsStream`.
- `ClientConnection::new_with_offer` (`client.rs:1210`) is called only from
  tests (about 80 sites in `conn/mod.rs`) but is not `#[cfg(test)]`. It ships
  with an `expect` (4.1).
- `server12.rs:782-852`: five introspection methods, each
  `#[allow(dead_code)] // not yet surfaced`.
- `ReplayWindow::with_capacity` and the ticket-lifetime builders (2.4).
- `codec/primitives.rs`: about 20 `#[allow(dead_code)]` codepoints.

Evidence: the allows themselves, plus the absence of callers outside
`#[cfg(test)]`. Fix: remove the blanket allows and let the compiler list what
is dead. Enforce with clippy `allow_attributes_without_reason`, or a text rule
banning crate- or module-level `allow(dead_code)`.

**10.5 Old crate names still on the wire and on disk.** Handover magic
`"PCTLSEST"` (`handover.rs:57`), the keylog probe file
`.purecrypto-keylog-probe-*` (`keylog.rs:256`), the test dirs
`purecrypto-keylog-*`, and "purecrypto negotiates" (`connection.rs:1615`).
The magic is a wire format, so renaming it needs a format bump. The rest is
free.

**10.6 A test outside a test module.** `server.rs:842`
`#[test] fn retry_keeps_unknown_extensions_and_psk_order` sits at file level,
not in `mod tests`. It works, but it blurs the production/test boundary that
the line-count tooling and readers rely on.

## 11. Where it assumes it runs, and what it touches

**11.1 `keylog::o_nofollow` hard-codes kernel ABI flag values per arch**
(`keylog.rs:290`). On an unlisted Linux arch it returns `None`, and the
symlink protection silently degrades to a racy pre-check. Nothing reports
this.

**11.2 The keylog probe writes outside the keylog path.** `file_keylog`
creates and deletes probe files beside the target, or in `env::temp_dir()`
(`keylog.rs:222-279`), to learn its own uid "without libc". That puts a file
in a directory the caller did not name (possibly a shared `/tmp`), and it
depends on `TMPDIR`. Alternatives: compare `meta.uid()` against the uid of a
file this call itself created (the `created` path already proves ownership),
or drop the ownership check for a pre-existing file and simply refuse any
pre-existing file not created by `create_new`. Both remove the third-party
write.

**11.3 Tests write into `target/`, which cargo owns.** `tests/openssl.rs:51`
(`../../target/peer-*`, holding private keys, removed only on success at
`:304`) and `keylog.rs` tests (`../../target/purecrypto-*`). That directory
belongs to cargo: `cargo clean` destroys it, review never sees it, and a
failed run leaves PEM private keys behind. The `../../target` hop also
assumes this crate sits exactly two levels under the workspace root, and
breaks if `CARGO_TARGET_DIR` is set elsewhere. Use `env!("CARGO_TARGET_TMPDIR")`
(cargo's sanctioned per-package scratch for integration tests) or a
project-owned scratch dir through the single helper from 1.8.

**11.4 `tests/openssl.rs` depends on the host.**
- It needs an `openssl` binary on `PATH` with ML-KEM groups and `-no_ems`.
  It is not `#[ignore]`d and does not skip, so it fails on a host without
  OpenSSL 3.5+.
- In the client case it binds `127.0.0.1:0`, drops the listener
  (`listen.take()`, `:92`), and tells `openssl s_server` to bind the same
  port. That is a TOCTOU port race under the `parallel` test budget.
- It polls with `sleep(10ms)` under a fixed 4 s budget (`:184`).

**11.5 Fixed wall-clock timeouts in tests:** 3 s, 250 ms and 30 ms in
`ureq_projects.rs:28-29,224`, 1 s sleeps in `drivers.rs:447,460`, 12 s in the
tokio tests. They are a flakiness risk on a loaded host or under the
`cores`-budget parallel runner. They exist because the connector and the
drivers take no clock (6.1).

**11.6 `drivers.rs:495` `public_https` reaches the public internet.** It is
`#[ignore]`d, which is correct.

## Other things noticed

- `Platform::check` (`connection.rs:228`) builds `SignaturePolicy::modern()`
  instead of reading `config.signature_policy`. It is correct only because
  `prepare_client` requires modern under Platform, so one rule is again kept
  by two sites.
- `connector.rs` handles `previous == None` with `Ok(None)` and builds the TLS
  `Config` (roots clone, `RootCertStore::mozilla()`) on every connect. For
  Mozilla roots that may reparse the whole bundle per connection; whether it
  does depends on `roots.rs` (pki scope). Build it once in `TlsConnector`.
- `Read::read` on the blocking `TlsStream` calls `self.flush()` after every
  `receive()` (`stream.rs:234`), which makes one write syscall per read even
  when nothing is queued. `pop()` probably returns empty and `write_all(&[])`
  is cheap, but `flush()` on the transport is not free.
- `handover.rs` doc line 59 contradicts line 30 (see 5.3).
- In the async handshake, `Poll::Pending if received_close_notify => return
  Poll::Pending` (`asynchronous.rs:145`) depends on `drain_wire` having
  registered a waker. That holds today, but nothing states the invariant.
