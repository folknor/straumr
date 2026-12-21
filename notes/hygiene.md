# Hygiene findings

```
1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.
```

Filed from the nine hygiene-hunt reports (scopes: tls-crypto, tls-protocol,
tls-trust, server, http, proxy, ws, sftp, workspace). Every hunter read code
only; nothing was built or run. "Reported by" names the scopes whose reports
carry the finding. Defects found on the way are in `notes/bugs.md`.

Several hunters described the enforcement available today differently. The
tls-crypto, tls-protocol, tls-trust and proxy reports say `brokkr.toml` holds a
single `[[check]] all` sweep and no text rules. The ws, sftp and workspace
reports say it holds `[manifest] lints_workspace_required`, `[[textlint]]`
rules and a `[[script_check]]` (sftp: three textlints and one script check).
The proxy report suspects lint-adoption work in parallel. Both readings stand;
see HYG-060.

---

## HYG-001 - Duplicate upstream HTTP conformance suites

Reconcile the diverged HTTP and server upstream integration suites in the
core, preserving their distinct coverage. The HTTP/2 server role remains a
separate API decision.

## HYG-004 - Documentation describes the crate straumr-tls was cut from

Reported by: tls-crypto (A1, A3, A5), tls-protocol (10.1, 10.2), tls-trust
(10.5, 10.7).

Features, modules, curves and infrastructure that do not exist are described
as live (tls-crypto: "the largest finding"):
- `linux-getrandom` feature with a documented `--no-default-features` escape
  to `/dev/urandom` (`rng/mod.rs:13-26,195`, `rng/linux_getrandom.rs:3`,
  `rng/wasm.rs:6`). The getrandom path is gated only on `target_os = "linux"`
  and an arch list; the documented escape for seccomp/gVisor sandboxes
  returning `EPERM` does not exist (see HYG-014).
- `wasi-getrandom` and a WASI preview-1 backend (`rng/mod.rs:37-41`,
  `rng/wasm.rs:26-28,55`; `wasm.rs:86` header with nothing under it). On
  `wasm32-wasip1` there is no `OsRng` and `try_os_entropy` returns `false`.
- `legacy-ec`, secp160/192/224k1, P-192, P-224, Brainpool, secp256k1, SM2,
  Ed448, X448, ML-DSA, SLH-DSA, FFDH (`ec/curves.rs:107-117,159-160`,
  `ec/weierstrass.rs:37,1493`, `ec/registry.rs:10-19,123,520,635,673,696`,
  `ec/ed25519.rs:172,201-202,245,764`, `wycheproof/ec_agree.rs:2-3,21-22,178`,
  `bignum/prime.rs:3-6`; `ec/mod.rs:116` test names secp256k1). Code has only P-256/384/521,
  Ed25519, X25519, ML-KEM-768.
- `std`/`fullrust`/bare-metal `no_std` (`rng/mod.rs:105-130`,
  `rsa/keys.rs:208-210`, `zeroize.rs:697`, `rsa/blinding.rs:25-26`;
  tls-protocol: about 20 sites incl. `config.rs:731,957`,
  `client12.rs:103,669,2218,2332,3475`, `signer.rs:7,28,268`). `lib.rs:2` is
  `#![no_std]` but `lib.rs:7` links `extern crate std` unconditionally and
  there is no `std` feature, so the "bare-metal returns false" branch and the
  all-zero salt fallback (`rsa/keys.rs:211-237`) are reachable only on wasi, by
  accident.
- Infrastructure: "CI `cargo check`s both arm and thumbv7neon"
  (`rng/linux_getrandom.rs:30-33`), "the Intel SDE CI job"
  (`cipher/aes/wide_x86.rs:1405-1406`) - there is no `.github/` or CI config;
  the "Valgrind harness, `tests/ct_valgrind.rs`" (`bignum/prime.rs:172-173`,
  `bignum/boxed.rs:161`, `bignum/uint.rs:336`, `bignum/ct_inverse.rs:179`,
  `bignum/safegcd.rs:264`, `ec/weierstrass.rs:145`, `ec/p256_field.rs:88`,
  `ec/curve25519/field.rs:122`) does not exist, `ct::declassify*` are empty
  (`ct/mod.rs:24-32`) and about 60 call sites in 17 files still declassify for
  it; CT claims in CPU.md rest on them; `tools/wycheproof/convert.py`
  (`wycheproof/common.rs:3-4`) does not exist, so the 81 converted vector files
  cannot be regenerated and their line format is undocumented; "audit
  04-rng.md, F1" (`rng/mod.rs:331`); `crate::key::Secret`/`crate::key`
  (`zeroize.rs:61-62`, `ec/x25519.rs:260-263`) papered over with a `cfg_attr`
  link hack; "the crate's only use of `unsafe` outside the `ffi` module"
  (`rng/mod.rs:278`, `linux_getrandom.rs:40`, `wasm.rs:46`) while
  `allow(unsafe_code)` appears in 23 files.
- The brief's own `wycheproof/` paths are stale: the harness is
  `src/wycheproof/` with data in `testdata/wycheproof/` (tls-crypto).
- DTLS/QUIC remnants: the `DTLSv1_*` versions, the connection-ID error and
  handshake types are gone, and `config.rs`, `keylog.rs`, `connection.rs`
  prose fixed; DTLS mentions remain in comments across `conn/`, `opts.rs`
  (`DtlsOpts`), `crypto/`, `codec/primitives.rs` and `secret.rs`.
- Stale numbers (tls-crypto A5): CPU.md "79 attributes / 298 unsafe blocks in 23 files" and "17,893 cases in 81
  files", `kdf/pbes2.rs:112,116-117,163` restating `10_000`/`10_000_000`/
  `600_000`. Reword per the house rule; not enforceable beyond deleting.

Fix: one pass deleting each reference or making it true; reinstating the
Valgrind harness and the converter is the only way to make the CT and corpus
claims true again (tls-crypto).
Enforcement: a test parsing `Cargo.toml` `[features]` and rejecting any
`` `name` feature `` or `feature = "name"` in `src/**` that is not declared
(tls-crypto).

## HYG-006 - Predecessor names in TLS formats, crypto labels and prose

The TLS ticket AADs, client-auth binding labels and handover magic keep the
predecessor spelling on purpose (commented at each: domain separators, and a
respelling breaks issued tickets or handover between builds); TLS prose names
are fixed. Remaining: RSA blinding and X.509 PSS salt labels, and predecessor
names in test fixtures outside the TLS protocol scope.

## HYG-007 - TLS CPU dispatch test controls

Consolidate the AES/GCM-specific thread-local caps and per-backend tier
reporting. The gate covers the portable and Sandy Bridge runtime masks.

## HYG-010 - RSA: two private-key implementations, two blinding policies

The blinding seed derivation, its label and the instance and per-op salts now
live once in `rsa/blinding.rs` (`derive_seed`, `instance_salt`,
`per_op_salt`), and the per-limb image of `d` is wiped. What remains: the
fixed-width `RsaPrivateKey<LIMBS>` (public API of `x509/cert.rs`
`Certificate::issue*`) still carries its own CRT path, per-call blinder and
zeroize list beside the boxed key's cached Coron pair. Deleting it, or making
it a wrapper over `BoxedRsaPrivateKey`, changes the x509 issuing API.

## HYG-011 - RSA size floor spelled in several places with different values

The policy floor is one `signature_registry::DEFAULT_MIN_RSA_BITS`. Still
open: `rsa/boxed.rs` `MIN_RSA_BITS = 1024` (parse), `MIN_RSA_KEYGEN_BITS`,
exported `MIN_RSA_INSECURE_BITS`, and `_with_floor`/`_insecure` pairs on five
boxed parsers plus `x509/pubkey.rs`. Fix: one `RsaPolicy { min_bits,
max_bits, max_e_bits }` passed to a single parser per encoding (a public API
change across rsa and x509).

## HYG-012 - Curve and algorithm OIDs and constants defined twice

`ec/p256.rs` now reads `b`, `Gx`, `Gy`, `n` from `CurveId::P256.params()`;
the `O_CLOEXEC` table exists once. Still open:
- OIDs: `ec/curves.rs` `named_curve_oid` vs `x509/mod.rs` (P-256/384/521);
  `rsa/encoding.rs` `RSA_ENCRYPTION_OID` vs `x509/mod.rs`; PBES2 OIDs in
  `kdf/pbes2.rs` restated as test oracles in `wycheproof/mac_kdf.rs`.
- `MAX_LIMBS = 9` in `ec/weierstrass.rs` and `bignum/safegcd.rs`;
  `ec/boxed.rs` `MAX_ORDER_LEN = 66` and the 72-byte buffer in `ec/mod.rs`.

## HYG-014 - RSA blinding still uses the infallible OS entropy adapter

`rng::try_os_entropy` no longer panics: an OS failure degrades to the
key-derived fallback like a missing source. Still open: the fallible entropy
API of the TLS handshake does not reach key construction or private
operations, and wasm's legacy void-returning host ABI can trap instead of
reporting a host error.

## HYG-015 - Public crypto constructors that accept bad input and panic later

Done: `kdf::pbkdf2` and `pbes2::encrypt`/`encrypt_pem` (and the key types'
`to_pkcs8_*_encrypted`) are the one fallible form; `RsaPublicKey::new`
returns `None` for an even or zero modulus; `ec::uint_from_be_hex` panics
in const context on a bad digit, odd length or overflow; `HmacDrbg`'s
`try_fill_bytes` reports an exhausted reseed interval. Still open:
`RsaPrivateKey::from_components*` accept an even modulus (panic on `raw`),
and `HmacDrbg::generate` still panics after 2^48 requests.

## HYG-016 - Crypto tunables fixed, private and not discoverable

PBES2 is done: `Pbes2Limits` (`min_iterations`, `max_iterations`,
`allow_cbc`) with `decrypt_with_limits`, `Error::IterationsOutOfRange`
carrying the observed count, public `Pbes2Params::DEFAULT_ITERATIONS` and a
`MAX_SALT_LEN` cap on encrypt. Still open: RSA floors/ceilings (HYG-011),
`MAX_RSA_PRIMES`, the exponent cap, the blinding refresh interval and the
DRBG reseed interval each sit where first needed; Wycheproof `acceptable`
tightening lives in per-file closures.

## HYG-018 - RSA blinding still reaches ambient entropy

Fixed-size and boxed RSA private keys draw blinding salts during construction,
cloning and private operations through `rsa::blinding::{instance_salt,
per_op_salt}`. Supplying the TLS entropy source now controls the PSS salt,
but these separate side-channel protections still draw from the OS.

## HYG-019 - Windows platform verification uses its own wall clock

Built-in TLS certificate verification, ticket ages and replay expiry can use
the clock from `Config`. The Windows platform verifier calls
`CertGetCertificateChain` with a null verification time and still uses the
platform's time policy. The explicit certificate time override is still
separate from ticket age. It must not turn a frozen verification time into
permission to accept early data.

## HYG-020 - Ticket lifetime and session caps spelled in several places, already diverged

Issuance and storage now share `tls::limits::MAX_SESSION_TICKET_LEN` on both
versions, with asserted relationships. The per-engine ticket lifetime setters
remain inaccessible through the public Config.

## HYG-021 - TLS record-size and codepoint values spelled beside their named owners

Record tests still restate record-length constants. Derive the record size
limit from the plaintext fragment cap and add enforcement for duplicate
record-size literals and named codepoints.

## HYG-022 - TLS engine rules restated per constructor

Reported by: tls-protocol (1.5, 1.6, other: `Platform::check`).

The `Connection { .. }` literal is built five
times in `connection.rs:864-993`. `Platform::check` (`connection.rs:228`) builds
`SignaturePolicy::modern()` instead of reading `config.signature_policy`,
correct only because `prepare_client` requires modern under Platform.
Fix: `Config::version_plan() -> Plan` shared with `check_versions`; one
constructor.

## HYG-023 - TLS peer-facing limits scattered; three overlapping "quiet peer" budgets

Engine and driver bounds live in `tls/limits.rs` with const-asserted relations
and a `tls-limits-owner` textlint over `conn/`, `connection.rs` and the drivers;
the three quiet-peer budgets are documented there as deliberate layers.
Remaining: `codec::MAX_EXTENSIONS` and the PSK bounds in `psk.rs` sit outside
it; replay retention, ticket-age deviation and window capacity have no public
knob beyond `ReplayWindow::with_capacity`; tests still drive replay expiry
through private `check_and_insert_at`.

## HYG-024 - TLS configuration validated and translated per connection, not at `build()`

The ureq connector now builds its `Config` once per connector. Remaining as
filed: `ConfigBuilder::build` validates nothing (min > max, empty cipher
restriction, server without identity, platform verifier with roots/CRLs, missing
RNG surface at first connect); each connection re-translates into the engine
configs and clones the full `Config`; `pub` fields; `InappropriateState` and
`Decode` overloaded for configuration and wire errors. Fix: fallible `build()`
with a `ConfigError`, validated and translated once behind an `Arc`; this
changes every caller in the workspace.

## HYG-026 - TLS driver behaviour diverged between blocking and async

Close_notify is one rule for both drivers (`TlsStream::reached_end`): end of
stream, never an error, answered on TLS 1.2 and kept half-open on TLS 1.3,
tested through both drivers in `tests/drivers.rs`. `WantSigner(None)` backs off
(`SignerWait`) instead of spinning; the blocking read flushes only when the
engine queued output; the async close-notify Pending invariant is stated.
Remaining: connector errors still lack the host (wrapping the `io::Error` hides
ureq's timeout and certificate downcasts, so it needs ureq-side context);
`off_thread` spawns a thread per blocking-verifier read (and per async signer
pause); `TlsStream.failed` is still call-order safety; the outbound queue is
unbounded when the caller never pops.

## HYG-027 - TLS 1.2 engines re-implement the record layer; engine state as `Option` plus `expect`

Reported by: tls-protocol (5.1, 5.2, 5.3, 10.6).

`ClientConnection12`/`ServerConnection12` each carry their own `hs_pending`,
`budget`, reassembly check (`client12.rs:1825`, `server12.rs:1281`, vs
`common.rs:446`) and `read_tls`/`write_tls`/`process_new_packets`, while TLS 1.3
shares `ConnectionCore`; `client12.rs` initialises them twice (`:974`, `:1118`);
the same bound is tested three times (`server12.rs:2806`, `client12.rs:3020`,
`common.rs:993`). Recommended rewrite: one version-parameterised record and
reassembly core, four handshake state machines over it. About 40 production
`expect("suite set")`/`expect("master set")`/`server_random.expect` sites
(`server.rs:1642,3027,3106`, `server12.rs:1888-2408`, `client.rs:3090-3491`,
`client12.rs:2241-2705`) rest on call order; a reorder turns one into a
peer-triggerable panic. Fix: typestate (`State::KeysDerived{suite, master,
randoms}`); enforcement: text rule banning `.expect("... set")` in `conn/`.
`server.rs:842` `#[test] fn
retry_keeps_unknown_extensions_and_psk_order` sits at file level outside
`mod tests`.

## HYG-029 - Keylog: kernel ABI flags per arch, written twice, and a probe outside the keylog path

Keylog write failures are reported (`TlsKeyLogFailed`), the `O_NOFOLLOW`
table is one `cfg_select!` with one fallback, and the ownership probe no longer
leaves the directory the caller named. Remaining: an unlisted Linux
architecture still degrades to the racy symlink pre-check.

## HYG-030 - Certificate verification clock and request plumbing

The TLS and Config entry points still resolve verification time differently,
and a missing clock is reported as CertificateExpired. Consolidate the
verification request across the protocol call sites and give missing time a
distinct error.

## HYG-035 - System trust snapshots and macOS keychain handling

RootCertStore accepts explicit file and directory overrides. SystemTrust
still reads the environment when constructed. Its macOS backend reads system
bundles, so administrator keychain trust edits remain invisible.

## HYG-036 - Trust path failures still lose candidate and certificate context

Public root and CRL insertion and path search still map X.509 failures to
BadCertificate. Native and extra-root diagnostics preserve the underlying
X.509 rejection. Preserve the reason and candidate index for each failed
path, and report missing Windows verification names explicitly.

## HYG-037 - Trust store growth

Certificate and SPKI distrust lists are unbounded vectors with linear lookup.
CrlStore and RootCertStore also use uncapped stores and linear scans. Check
the TLS handshake bounds before merging peer-provided CRLs.

## HYG-039 - PSL regeneration is outside the gate

The generated table records the upstream revision and digest. The generator
can verify it offline against that input. Record the revision in the crate's
NOTICE and wire the offline comparison into the gate.

## HYG-040 - Test-only crypto helpers and inherited documentation

Decide how to organize the test-only bignum inverse and prime routines,
RSA prime generation and PSS, ECDH, and their helpers. Keep their independent
verification coverage. Review whether Wycheproof parser failures need the
entire test-vector record. (The test hex decoders are now one
`test_util::from_hex{,_vec}`.)

## HYG-041 - CPU dispatch assumes a baseline x86-64 build, unchecked

Reported by: tls-crypto (K, other).

CPU.md says build distributables with the baseline CPU; nothing checks it; a
`-Ctarget-cpu=native` build silently becomes AVX2-requiring;
`tls_gcm_dispatch` checks only with `STRAUMR_EXPECT_XMM` set by hand. A test
failing when `cfg!(target_feature = "avx2")` and an env opt-in are absent would
hold it. (`cpu.rs` probing `fma`/`f16c` only to gate `avx512f` and `bmi1`/`bmi2`
independence were verified correct by the hunter.)

## HYG-042 - Server configuration surfaces still expose distinct policies

Transport defaults used by multiple drivers share definitions. The drivers
still expose different default concurrency limits and head timeout semantics.
A unified public configuration needs to express the plain driver's head and
keep-alive budget alongside the web drivers' separate idle timeout, and account
for the stub's fixture collection limit.

## HYG-043 - Server retry and deadline policies still differ by driver

OS wait caps and the default accept retry interval are shared. The blocking
and Tokio accept loops still own separate backoff state. The TLS and blocking
drivers still implement socket timeout retry separately.

## HYG-045 - Server tunables and blocking waits

Fixed defaults that still lack tuning include poller spare lifetime and retry
policy, blocking read slices and Windows accept polling, Tokio TCP keepalive
and user timeout, worker limit, upload yield frequency, idle buffer size,
zstd level, and gzip header bytes. The listener and connection drivers read
injected monotonic time, while kernel and condition-variable waits and Tokio
wakeups use their driver's timers.

## HYG-046 - Server `Limits` clamp instead of refusing

Reported by: server (2b).

`Limits::with_max_head_bytes` clamps to `24..=32 MiB`, `with_max_start_line` to
`16..=16 MiB`, others likewise; the doc example `with_max_start_line(1)` gets 16
silently. Fix: `Limits::validate() -> Result` called at `Server::bind` and
`Server::new().serve()`. Enforcement: a test.

## HYG-047 - Server diagnostics still miss several fallback and resource events

Report idle keep-alive eviction, poll wait and registration failures,
executor fallback and worker or producer spawn failures. Compression setup
errors are available through the reply error, but no shared diagnostic is
emitted. Cover error redaction across the full HTTP error inventory.

## HYG-049 - Server per-site policies: upgrade validity, fallback error reporting, and platform cfg

Upgrade and tunnel validity still relies on the wire's supported upgrade
kinds and the corresponding contract at the worker call sites. The shared
invalid-response fallback retains the response shape, while web and stub
drivers still lack the blocking driver's response failure event. Keep the
kqueue and poll fallback platform lists in web/park.rs complementary.

## HYG-051 - Server call-order invariants and Windows descriptor mode

Unix disconnect probes and readiness reads use per-call nonblocking reads.
Windows still toggles the socket mode, including temporarily restoring
blocking mode for a TLS probe write. The adapter reconstructs its driver
per operation and does not support a connection-wide deadline. Registry
expects still rely on registration and shutdown call order. Document the
poller's delete-after-unlock protocol and model it with a concurrency test.

## HYG-052 - Server thread pools and growth outside the crate's caps

The async reader adapter uses the blocking crate's separately configured
pool. The synchronous stream producer pool has no per-app permit, and
synchronous offload captures the ambient Tokio handle. The stub retains
complete calls for inspection until drop, with no retention limit.

## HYG-054 - Server host assumptions

Precompressed siblings depend on modification time ordering and weak ETags
include device and inode. Unix binds require an operator-controlled directory
and do not validate its permissions. Tokio's Linux TCP_USER_TIMEOUT is
undocumented, and the blocking servers do not configure the same socket
options. Entry::wake assumes shutdown of the read side wakes blocked reads;
kernel behavior on macOS and BSD remains unverified. The Windows poller wake
still uses loopback UDP.

## HYG-057 - Remaining diagnostic coverage gaps

Use the shared diagnostics channel for unavailable OS entropy outside TLS,
blinding-cache contention, HTTP origin-pool eviction, and proxy PAC worker
quarantine and password backoff, settings
refresh and selection, skipped bypass entries and individual failed WPAD
candidates. SSH cleanup and local-operation diagnostics are tracked with
the SFTP errors. Server worker and platform fallback events are tracked
with server diagnostics.

## HYG-059 - TLS role flags compile both engines

TLS role flags still gate entry points while compiling both engines.
Proxy platform reachability and the server files API on Windows remain
separate portability work.

## HYG-061 - Blanket and stale `allow(dead_code)` instead of per-item `expect`

Reported by: tls-protocol (10.4).

- tls-protocol: the module-wide allows are gone; per-item `expect(dead_code)`
  remain on engine accessors in `conn/client.rs` / `client12.rs`, and
  `lib.rs` still allows dead code over `tls` for single-role builds.
  `server12.rs` `// not yet surfaced` builders, the ticket-lifetime builders
  and about 20 `codec/primitives.rs` codepoints still use `allow`.

Fix: remove the blanket allows and let the compiler list what is dead;
per-item `#[expect(dead_code)]`.
Enforcement: clippy `allow_attributes` (restriction, at warn) or
`allow_attributes_without_reason`; a text rule banning crate/module-level
`allow(dead_code)` and `allow\(dead_code` in `crates/**/tests/`.

## HYG-063 - Features that mean different things in different crates

TLS role flags still gate entry points. Server Tokio support depends on
its web layer. Server public-suffix forwarding needs a policy decision for
client authentication.

## HYG-065 - Package and source attribution verification

Verify the published crates' packaged contents against the package file
inventory and remaining per-source copyright lines against upstream.

## HYG-072 - straumr-http driver limits remain fixed

The client driver names the request URL, field count and field byte bounds,
response head bounds, body block size, origin and stream caps, and HTTP/2
interim cap. Most still have no configuration surface. Give callers control
over the peer-facing limits and consider a separate, smaller cap for buffering
helpers, which currently share the default 2 GiB streaming body limit. Review
the remaining fixed body-reader, decoder, pump, Happy Eyeballs and deadline
fallback budgets.

## HYG-073 - straumr-http: lists and predicates restated at call sites

Reported by: http (1.3, 1.4, 1.7, 1.8, 5.1, 5.3).

- TLS authenticates a DNS name without its trailing dot. URL origin and
  address overrides retain the original URL identity. Decide whether pool
  and address overrides should also normalize trailing dots.
- Body framing twice: h1 sends `Content-Length` only for non-empty and chunked
  for unknown (`session.rs:306-310`); h2 adds `content-length: 0` for empty
  POST/PUT/PATCH (`:325-330`); whether `h1::Request` adds one was not confirmed.
  One outgoing-framing function.
- Response header validation (`session.rs:392-402`) separate from the engine's;
  engine-accepted bytes can fail `HeaderValue::from_bytes` as `Protocol`.

## HYG-074 - Legacy HTTP client constructors accept unchecked settings

Validated construction is available through `BlockingClient::try_new` and
`Client::try_tokio`. The legacy constructors retain their existing behavior
for callers. Decide whether a release should require validation at every
construction entry point and express disabled reuse with one configuration
setting instead of either `max_idle_per_host: 0` or `pool_idle: 0`.

## HYG-075 - straumr-http `Error` is a `Copy` unit enum that sheds context

Reported by: http (4.1, 4.2, 4.3, other: proxy vocabulary).

`Error::Connect` covers NXDOMAIN, refused, unreachable, socket tuning
(`transport.rs:146-151`), the `io::Error` discarded by `map_err(|_|
Error::Connect)` at four sites. `Direct` and `Unix` map every TLS failure to
`OriginTls` (`transport.rs:85,128`), discarding what `tls::is_certificate_error`
(`tls.rs:141`) inspects. All h1 parse errors become `Protocol`
(`session.rs:526-531`, keeping `UnexpectedEof`), all h2 errors `Protocol`
(`:571`), other `io::Error`s `Transport` (`request.rs:51-57`). No error names
URL, host, address or stream. `Copy` is load-bearing: `p.failure`
(`client.rs:87,196`) replays one error to many waiters. Misfiled: multipart
`getrandom` failure as `Invalid` (`body.rs:455`); thread-spawn failure as
`Connect` (`session.rs:868`); origin cap and body limit both `Limit`; `NotSent`
for admission refused, origin evicted mid-acquire (`client.rs:169,245`), deadline
passed (`session.rs:415`), and the pump's normal idle exit
(`session.rs:708,713`), which then reaches `x.finish(result)`
(`session.rs:974`) though `active` should be empty. `let _ =
job.tx.try_send(..)` at `session.rs:207,234,415,419,429,972` (intentional), but
`Exchange::head` also ignores a full channel - safe by count, not type. The
proxy error vocabulary (`Proxy`, `ProxyTls`, `ProxyAuthentication*`,
`ProxyRefused`, `Socks`) lives in straumr-http's `Error`, forced by `Connector`
returning `straumr_http::Result`.
Fix (hunter: big, worth it): `Error { kind, url: Option<Url>, source:
Option<Arc<dyn std::error::Error>> }` with `kind()`; the connector could then
carry its own error type.
Enforcement: by the type, and a text rule against `map_err(|_|` in non-test
code.

## HYG-076 - straumr-http pool locking and shared-state invariants

Reported by: http (4.4, 7.1, 7.2, 7.4, 8.1, 8.2, 8.3).

The pool and response pipe still panic on poisoned mutexes during normal
operation. Define the state recovery policy for each lock before allowing
normal operations to resume after a panic.
`Exchange::deadline` locks `pipe.data` every tick per stream
(`session.rs:253`). One OS thread per connection with the blocking driver
(`session.rs:865`): 256 origins x 64 per host, about 16k threads. DNS lookups
are not cancelled: `async_net::resolve` runs `getaddrinfo` on the `blocking`
pool and a hung resolver fills it (500 cap), with `Body::reader` uploads
queueing behind. `p.failure` is never cleared except by overwrite (bounded).

## HYG-077 - straumr-http ambient I/O and redundant runtime machinery

Reported by: http (5.2, 6, 10, 11, other).

Timeout budgets in five places (`until()` `client.rs:107`, `send()` total timer
`:257`, `acquire` re-check `:229-234`, `Response::poll_read` own `Timer` and
`now >= end` `:542`, `Session::tick`); no type owns a `Deadline`. DNS
(`socket.rs:122`) has no resolver injection. The tokio driver still uses
`async_io::Timer` for every deadline (`client.rs:110,258,502`,
`session.rs:880`, `socket.rs:169`) and needs `async-io`, `async-net`, `blocking`
unconditionally, so tokio users get async-io's reactor thread and the
`blocking` pool. `Driver::Blocking` and `Socket::AsyncIo` are two names for one
thing. `Response::chunk` allocates 16 KiB
per call (`client.rs:515`); `follow()` clones `req.headers` per hop
(`client.rs:374`) to rebuild a `Request` (`:439-454`); a reusable head plus
one-shot body would remove both.

## HYG-080 - Proxy environment validation is deferred to lookup

The builder still reports malformed proxy variables only when routing a
matching target. Consider an eager validation API that names the affected
variables and preserves the existing lookup-time behavior for callers.
Explicit and environment routing should retain their documented loopback
defaults. Add a table test through both inputs.

## HYG-081 - straumr-proxy: scheme slots, loopback and suffix rules written several ways

Reported by: proxy (1.2, 1.10, 7.2).

Loopback: `Bypass::matches` treats
`localhost`, `*.localhost` and loopback addresses as loopback;
`LoginPolicy::allows` only addresses (its test asserts `http://localhost:1` is
not plain-HTTP-safe). Suffix: `Bypass` `Rule::Suffix`, `LoginPolicy` `*.x`
(excludes the bare domain), PAC `dnsDomainIs` (plain `ends_with`). Report-only:
say in each place why it differs; not enforceable. Proxy identity three ways:
`Shared.down` keyed by `proxy.to_string()` rebuilt on every sort comparison,
`logins::Key`, `Resolver::lookup` login matching; a `ProxyAddr` with `Hash +
Eq`, enforceable by type.

## HYG-082 - straumr-proxy timeouts derived from `pac_timeout` per call site

Reported by: proxy (1.5, 2.2, 6.1).

`pac/script.rs` `fetch`: connect `t + 500 ms`, total `2t`, inner
`ProxyConnector::with_timeout(t)`; `winhttp.rs`: `recv_timeout(self.timeout *
2)` plus `WinHttpSetTimeouts(t, t, t, t)`; `cfnetwork.rs` `run`: `t` per script;
`PacScript::new`: `t` to load and per call; `process::run`: `t` per program,
posix `read` runs gsettings x2 + kioslaverc + nmcli x (1 + active connections),
so k x t with k unbounded; `wpad::candidates`: `t` for nmcli then 2t per
candidate; Windows `SystemSettings::read` ignores `t` (`let _ = timeout`);
`DNS_TIMEOUT` fixed 2 s. `Inner.timeout` stores the same value again
(`Options::build` copies it into `Engine::new` and `Inner.timeout`), doubling as
the settings-program timeout. `Instant::now()` directly in connector.rs (`until`,
`open`, `down`), logins.rs (`not_before`), resolver.rs, pac/script.rs,
process.rs, cfnetwork.rs; `SystemTime::now()` in ntlm.rs `filetime` (inner
`authenticate` takes `now`, `Client::step` fills it ambiently). Untestable
without waiting: 300 s down memory, 30 s PAC quarantine recovery, 2^n s password
backoff ceiling and reset, 300/30 s cache TTLs, 60 s refresh; `PacScript::new`
uses one timeout for load and calls.
Fix: one `Budget` passed down from `lookup`; a `Clock` carried by
`Resolver`/`ProxyConnector` (timers through `Clock::sleep_until`).
Enforcement: partly, a signature rule that `pac/` and `system/` take
`Instant`/`Budget`; `disallowed_methods = ["std::time::Instant::now",
"std::time::SystemTime::now"]` in a crate `clippy.toml` with one `#[expect]`.

## HYG-083 - straumr-proxy tunables hard-coded with no injection point

Reported by: proxy (2.1, 1.7).

Public: `ResolverBuilder` `refresh` (60 s), `pac_timeout` (3 s), `pac_failure`,
`pac_auto_logon`; `ProxyConnector` `with_timeout` (9 s), `with_keepalive` (60 s),
`with_limits` (head 16 KiB, total 128 KiB, legs 6). Hard-coded: connector down
memory 300 s, SOCKS local-resolve fan-out `.take(4)`; logins `MAX = 64`,
backoff `1 << doubts.min(6)` s; script.rs `MAX_SCRIPT` 1 MiB, `DNS_TIMEOUT` 2 s,
name cache 30 s/256, quarantine 30 s, script cache 300 s/30 s, Boa loop limit
20,000,000, recursion 400, 16 MiB worker stack, `Redirect::Follow(3)`;
process.rs `MAX` 1 MiB, 1 ms `try_wait` poll; handshake.rs 1024-byte chunk-line
limit (not in `Limits`); cfnetwork.rs 2048-byte string buffer (`text()`), so a
longer PAC URL (one carrying a token) becomes `None` and `Error::Pac("script
location")`, and a 0.05 s run-loop slice; winhttp.rs bare codes 12180, 12167,
12007, 12029, 12030, 12015.
Fix: a `Tuning` struct (or extended `Limits`) for operational values; protocol
limits as named consts in one `limits.rs`; WinHTTP codes from `windows-sys`
`ERROR_WINHTTP_*`.
Enforcement: partly, a text rule forbidding `Duration::from_secs(`/
`from_millis(` literals in `crates/straumr-proxy/src/` outside the defaults
module and `#[cfg(test)]`.

## HYG-084 - Proxy diagnostics still lose PAC context

Give named PAC and WPAD fetch and evaluation errors a typed source without
exposing URLs or script contents. Add a system fallback regression for a
reachable PAC server whose redirect destination is unreachable.

## HYG-085 - straumr-proxy: two handshake drivers and two password-refusal verdicts

Reported by: proxy (5.1, 5.2, 5.3, 4.3, 7.3, 1.9).

The blocking and async handshake drivers still have separate IO loops.
Only the connector can check its login permit and record pending password
writes. Share the remaining protocol-level driving behavior without imposing
connector state on the public blocking driver.

Three backoff policies (password 2^n s, down memory 300 s, PAC 30/300 s) each with
own clock and map. Duplicated
helpers: `wide()` in `system/winhttp.rs` and `sspi.rs`; `DOMAIN\user` split in
`ntlm.rs` and `sspi.rs` `Client::new`, both promising `user@domain` and neither
parsing it (works because NTLMv2/SSPI accept a UPN with empty domain); hex in
`digest.rs` `Hash::hex` (a `format!` per byte), `md.rs` `hex`, `tests/logins.rs`;
`.lock().unwrap_or_else(|e| e.into_inner())` about a dozen times (one
`lock_ignoring_poison`; `disallowed_methods` on `Mutex::lock` is heavy, a text
rule more realistic).
Fix: one generic driver over a small `Io` trait with optional permit hooks; one
challenge parser (`digest::parse` in its own `challenge.rs`) and one pure
`verdict(sent, offered, last) -> Verdict`.
Enforcement: same scripted transcript through both drivers; a challenge/verdict
table test from both paths.

## HYG-086 - straumr-proxy settings sources validate values on their own

Reported by: proxy (5.4, other: KDE trim, NetworkManager).

macOS marks "enabled with an empty host" `unreadable`; GNOME and KDE skip an
empty host as unset. `posix::network`
honours only `auto` (documented); NetworkManager manual browser-only settings
are ignored, worth a README note.
Fix: readers emit raw `(slot, Option<&str>, enabled)` triples and one function
in `system/mod.rs` applies the fail-closed rule.
Enforcement: a table test over the three readers with the same
misconfigurations.

## HYG-087 - straumr-proxy environment and host reached around the builder

Reported by: proxy (6.3, 6.4, 11).

System settings helpers inherit the application's environment, including
`PATH`, even when proxy and desktop variables are supplied by the caller.
Decide whether to inject the helper environment too. `pac/wpad.rs` `fqdn`
reads `/proc/sys/kernel/hostname`, `/etc/hostname`, `/etc/resolv.conf` (first
`search`/`domain` word): on FreeBSD/OpenBSD it returns `None` and WPAD's DNS
search silently does nothing; with several search domains only the first is
used; `gethostname(2)` is not pure Rust under libc and `std::net` has none, so
stating the limitation may be the answer; `candidates(fqdn, dhcp)` would make it
testable. `own_address` opens UDP sockets for `myIpAddress`; `resolve` uses the
system resolver on its own thread. Helpers found via `PATH` (`gsettings`,
`nmcli`, `scutil`, `LC_ALL=C` forced); a hostile `PATH` (CGI) runs anything;
Desktop detected only from
`XDG_CURRENT_DESKTOP`, usually unset under sudo/cron/systemd/SSH, so every
reader runs and a leftover KDE file can win on GNOME (acknowledged at
`choose`). Windows `SystemSettings::read` ignores `timeout` and reads the user's
settings via `WinHttpGetIEProxyConfigForCurrentUser`; under a service account
silently direct, undocumented. `src/` writes nothing; `tests/http.rs`
`scripts_from_files_and_text` writes a fixed `proxy-test.pac` into
`CARGO_TARGET_TMPDIR` (fine today). No CPU-specific code.

## HYG-088 - straumr-proxy locks held across blocking work; failures not cached

Reported by: proxy (7.1).

`Resolver::settings` holds `system.read` (`std::sync::Mutex`) while
`SystemSettings::read` spawns and waits on helpers (k x timeout); a failed read
leaves `*read` unchanged, so every later lookup repeats the slow read under the
lock and fails ("every connection waits k x 3 s and then fails"); cache the error
with a shorter TTL like `pac::script::Cache` does. `PacScript::find_proxy`
holds the worker mutex across `recv_timeout` by design. `logins.rs` `admit`
holds the per-login `MutexGuardArc` across the backoff `Timer::at` (up to 64 s,
intended). `lookup` runs all this on `blocking` threads and `until(end, ...)`
abandons the future but not the thread, so a stuck read parks threads up to the
pool ceiling (500). `await_holding_lock` catches only the async cases; a test
with a slow fake reader needs HYG-087's fix.

## HYG-090 - GNOME proxy settings retain plaintext password copies

The gsettings output and parsed values are wiped on normal drop. Malformed
helper output can still be released before wrapping, and growing the decoded
GVariant password can leave copies in freed allocations.

## HYG-091 - Proxy readiness regression coverage

Exercise the forward proxy path's health tracking with an ordinary regression
test that distinguishes failure to reach the proxy from a successfully
established forward connection.

## HYG-093 - Generic blocking transports own their handshake deadlines

Absolute-deadline entry points cover TCP sockets and Tokio streams. The
generic blocking `Read + Write` entry points still depend on caller-supplied
transport deadlines because their operations provide no cancellation hook.

## HYG-097 - Optional strict construction of WebSocket limits

The existing const builders clamp at construction and document their bounds.
A strict configuration path would have to validate raw inputs before using
those builders. Tokio send-ahead and post-deadline Close search now have
operator-settable limits.

## HYG-098 - Blocking WebSocket dial uses the HTTP poll-based transport

Blocking URL opening still uses async-io for the shared DNS, TCP, TLS and
connector path. Replacing the reactor throughout requires a synchronous
transport entry point on the HTTP connector contract, including custom routes.

## HYG-102 - SFTP resource-limit inventory and enforcement

Document the full resource-limit table, including exact Tokio send buffering bounds, and enforce ownership with a crate-scoped lint.

## HYG-103 - Enforce shared SFTP wire metadata

Add crate-scoped checks preventing production extension-name copies and
duplicate packet codepoints in scripted fixtures. Keep the independent wire
conformance vectors.

## HYG-104 - SFTP drivers duplicate process lifecycle

Share process failure classification and the remaining startup setup. Add
Tokio local-file resume parity and consolidate program discovery where
fallback semantics match. Test classification and API parity.

## HYG-105 - SFTP configuration validation still happens at connect

Provide a validated SSH configuration that resolves environment and paths before reconnect. Extend the session clock injection to teardown and separate shutdown and last-words time controls.

## HYG-106 - SFTP errors still lack cleanup and operation context

Capture blocking child kill and reap errors in connection failure detail where
possible. Attach local path or operation context to file I/O and limits,
preserve the executable name from caller-supplied commands, and give
cross-session handles and mismatched checkpoints their own errors. Replace
transport timeout placeholders with a private result type. Add events for
accepted new host keys, refused handle close and retained temporary files.
Keep SSH stderr text out of diagnostic events.

## HYG-107 - SFTP client repeats path and reply handling

The request encoder rejects invalid paths. The high-level client also checks
its arguments early so invalid calls fail before settling prior requests.
Consider a path type that carries that validation into encoding without
rescanning. Factor remaining repeated settle, call and reply handling where
operation semantics match.

## HYG-108 - Blocking SFTP workers can outlive their session

A ProxyCommand grandchild can keep the blocking stderr pipe open after ssh exits. Make blocking stderr cancellation and child reaping bounded, and test inherited stderr for both drivers. Document the blocking polling invariant and review the Tokio process feature boundary.

## HYG-109 - SFTP OpenSSH copies and version floor

Document the OpenSSH functions mirrored by prompt formatting, password limits and stderr classification. Verify the boundary cases with real OpenSSH, and address old or shadowed ssh binaries and platform-specific printenv discovery.

## HYG-110 - SFTP secret lifecycle and API surface

Review Secret equality and zeroization, public wire items, blocking dispatch macro and enum exhaustiveness. Failure messages can contain peer identity and banner text as documented.
