# Structural findings from the design hunt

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

Shape and placement: facts that should be types, and moves, splits and rewrites.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## STR-017 - Test sources and keys of straumr-crypto are shared by path

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`#[path = "../../straumr-crypto/src/fixture_drbg.rs"]` compiles this file again in `crates/straumr-tls`
(`tests/pki.rs`, `tests/support/party.rs`), twice in `devtools/bench` and in `devtools/fuzz`.
`test_util.rs`, which includes it, is compiled into the unit tests of straumr-tls. Each inclusion makes
another type. To make that work, `lib.rs` has `extern crate self as straumr_crypto`.

It also declares `impl CryptoRng for FixtureDrbg<Sha256>`, a deterministic generator marked as secure,
inside the `src` directory of the published crate. It is included only under `cfg(test)`, so it does not
reach users as API, but its source ships in the package.

Make an unpublished crate `straumr-test-crypto` that depends on straumr-crypto, for all users outside it.
The crate's own unit tests cannot use it, since they would see a second straumr-crypto. They keep a small
private version, or `straumr-test-support` gets the generator over its own xorshift.

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`crates/straumr-crypto/src/fixture_drbg.rs` is included by path in `pq.rs`, `devtools/bench` twice,
`straumr-tls/tests` twice, and in the crypto tests. In the fuzzer it belongs to `pq.rs`, and
`tls_peers.rs` and `tls_wire.rs` fetch it from there as `crate::pq::fixture_drbg`, which is an owner by
accident. A `straumr-test-crypto` crate can hold it for all but the unit tests of `straumr-crypto` itself,
which would otherwise see two copies of the crate. The PEM files reached by `include_str!` across crates
could move there too; `straumr-test-support::pem` has some of them already.

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`crypto/signature.rs` and `fixtures.rs` both include `crates/straumr-crypto/src/fixture_drbg.rs` with `#[path = "../../../../crates/..."]`, and `fixtures.rs` includes test keys from that
crate's `testdata`. A source file of a published crate is thus compiled into two foreign modules, outside its own API. It should be in `straumr-test-support`.

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

**Sources of another crate** are compiled into tests by path: `straumr-crypto/src/test_util.rs` in `lib.rs`, and
`straumr-crypto/src/fixture_drbg.rs` in `support/party.rs` and `pki.rs`. They belong in a test-support crate.

*Hunter `test-kit`; paths relative to `crates/`.*

The RSA test keys have two owners, `test_support::pem::RSA_2048` and `rsa_test_key_a()` in
`straumr-crypto/src/test_util.rs`, a file that `straumr-tls` compiles a second time by path.

## STR-021 - Measure single-block x86 GHASH against the last POLYVAL power

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Measure the existing `gf_mul_x86` path and a version that calls `clmul_x86::dot` through
a `WideXmm` entry with the last table element read little-endian. That element already
holds the first power. Use the same host and build for both measurements:

```sh
brokkr bench --versus mask --rounds 5 tls-bulk --build x86-64 --suite tls13-aes128-gcm --record-bytes 4 --bytes 4194304 --mask westmere,sandybridge
```

Compare each mask with itself across builds. A mask on a newer host checks dispatch
and measures that host only. If small records hold their speed, remove `gf_mul_x86.rs`
and the extra `h` in `gcm/engine.rs` and its wipe. Keep the table wipe and cover the
new entry in `gcm/tests/engines.rs` and against the bitwise oracle in `gcm/ghash/mod.rs`.

## STR-044 - Share RSA and PSS fixtures with TLS

Share the synthetic `rsa_key_of` in `crates/straumr-tls/src/signature_registry/mod.rs`
and `crates/straumr-pki/src/signature_registry/tests.rs`. Pass the modulus size policy
explicitly. TLS uses the default and PKI exercises the full supported range.
Use the raw PSS fixtures in `crates/straumr-crypto/src/pss_fixture.rs` in the presentation
tests in `crates/straumr-tls/src/tls/shown.rs` where the fields coincide. Preserve the
ability to encode absent parameters, unsupported identifiers and malformed fields.

## STR-065 - Compare compact X.509 document views with the measured baseline

Measure actual compact layouts against `crates/straumr-pki/tests/document_storage.rs`.
On 64-bit Linux, requested heap bytes including one DER, with a projection for validated u32
ranges into shared DER and u32 CRL positions, were

| input | rows | retained | peak | projected retained |
|---|---:|---:|---:|---:|
| standard CRL | 262144 | 25133420 | 25133420 | 19890540 |
| large CRL | 4194304 | 402620783 | 402620783 | 318734703 |
| OCSP with SHA-1 sized hashes | 212368 | 70373990 | 70373990 | 44040214 |
| dense OCSP with empty hashes | 262144 | 55574694 | 55574694 | 37486758 |
| Name | 986894 | 82899138 | 150008002 | 44410267 |

Index alone projects 24084844 and 385843567 bytes for the CRLs. Try ranges with the index,
which together clear 20% savings, and measure peak during construction too. Cost the change
from public owned rows to borrowed views, including callers that need an owned copy. Keep
wide offsets for larger custom budgets, all validation at admission and infallible lookups.

## STR-072 - Smaller axes of trust

In `straumr-pki/src/pki`, carry the diagnostic issuer as a unit into
`judgement.rs::SearchDetail::PathRejected` from `search/work.rs`. Compare the bounded linear
caches in `Work::edges`, `SignatureWork::crls` and `search.rs::Findings::refused` with compound
key maps, preserving first refusal, order and charging. Rename `profile.rs::CaRole` to reflect
all certificate roles, including leaf and OCSP responder.

## STR-078 - Organize the TLS trust tests

In straumr-tls separate live surveys and their SMTP client from loopback name tests.
Keep crew limit tests grouped with driver tests and preserve the link in
`scripts/check_tls_evidence.py` to abandoned checks.

## STR-079 - Work per handshake on platforms with many extra roots

Measure handshakes with up to 4096 extras on native Windows and macOS. Before sharing a
Windows extras store, demonstrate isolation from each call's peer chain, stapled responses
and mutable certificate properties under concurrent validation. Check collection order and
chain selection. On macOS establish a safe shared lifetime and thread contract for retained
SecCertificate objects before caching them. Re-read trust settings in every domain per check.
Compare expired pins, changed settings, errors and concurrent use on both native bindings.

## STR-203 - Numbers of the web runtime that can be swapped, or mean two things

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/streaming/`, and `src/` and `tests/` are those of the crate.*

- `Http2::reset_budget(burst, per_response)` and `control_budget(burst, per_work)` have the same
  problem and take it from the engine's `Config`.
- **`Config::upload_yield_every` has two units.** Its own documentation says parser events on the
  asynchronous path, and reads that find something on `blocking::Server`. HTTP/2 does not use it at
  all, which is not said. One setting, three meanings. Either count one thing (blocks delivered)
  everywhere, or drop the setting, since `h2` lives well with a constant (`ROUNDS`).
- **`BLOCK` is five decisions in one constant.** It is the unit of progress for deadlines (`Pace`),
  the size of a read, the most that `Ahead` keeps, the least that an `Outbox` holds, and the size
  of the pipe of a worker and of `runtime::sse`. `src/tuning.rs` states the opposite principle: "two
  values that are equal here have nothing to do with each other unless one is made from the other".
  Name each and derive them explicitly.

## STR-204 - Failures of the web runtime that are only prose, or lose their reason

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/streaming/`, and `src/` and `tests/` are those of the crate.*

- **`local::bind`** reports a parent that is writable by others or has the wrong owner
  (`PermissionDenied`), a file in the way (`AlreadyExists`) and a live server (`AddrInUse`) as
  strings in an `io::Error`. The system's own `EACCES` has the same kind as the first. A deployment
  that wants to act on "somebody else is serving" as against "fix the directory" has to match text.
  Add a public `UnixBindError` as the payload.
- **Internal faults are typed only in part.** `DriverFault` exists for this, but
  `h2::Conn::digest` ("server received a response event"), `Exchange::poll` ("unexpected HTTP head
  state"), `runtime::Local::bind` ("Unix listener owner ended during bind") and
  `producer::broken_off` make strings.
- **`Cancelled::MailboxClosed` is a public variant for a private sentinel.** `h2::job::gone` says
  that it is "never told to anybody", and `Job::work` swallows it by asking `mail.is_over()`. It is
  there because `Runs::alive` must return a `Cancelled`. With a type of its own for "nobody wants
  this any more" in `Runs`, the public enum loses a variant that no caller can meet.

## STR-206 - Files of the web runtime that do several jobs

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/streaming/`, and `src/` and `tests/` are those of the crate.*

**`h2.rs`**: the public settings (`Http2`), the traits, the shared read block (`Input`,
`READ_INTO`), the order of sending (`Queue`, `fill`, `join`), and the connection. Split into
`h2/{settings, link, input, schedule, conn}.rs`, beside `h2/stream.rs`, which has one stream and
what outlives it. The schedule and `Input` can be tested alone.

`h2::Conn` has 30-odd fields. About a dozen of them (`eof`, `draining`, `stopped`, `evicted`,
`served`, `resumed`, `dismissed`, `told`, `last`, `farewell`, `idle`) are a state
machine written as independent flags. Comments and `debug_assert!`s say which combinations cannot
occur. At least the end is one enum:
`Open`, `Leaving { why, until }`, `Said { result, told }`. `excused`, `parting`, `heads`, `dismiss`
and `settle` would then match instead of combining six bools each.

`Stream` has the same in small: `complete`, `expects`, `continue_due`. Whether a stream is open is
said by where it is, in `Conn::streams` or in `Outlived`. The wait for what outlives the connection
(`Conn::outlive`) needs only `Outlived`, the bell, the clock and the limits, and could be a type of
its own, which would have to tell the same loss as `Conn` does when it is dropped.

**`blocking.rs`**: the public server, the executor (`Exec`, `Call`, `Crowd`), the
session API (`Session`, `Event`, `Next`, `Notify`, `parked`), the HTTP/1.1 wire, the HTTP/2 line,
the lent upload, and the public `Stream`. Split into `server`, `exec`, `session`, `wire`, `upload`
and `stream`. Much of its import list then becomes local.

**`drive.rs`**: public settings (`Config`, `OnDisconnect`, `Resources`), the driver of
a caller's blocking stream (`serve_connection` and the `impl`s for `&mut Socket<S>`), the traits,
the upload, the producer's sink, the buffers, and the HTTP/1.1 loop. The settings belong in
`streaming/config.rs`, the blocking stream beside the other drivers, and what is left is `streaming/h1/`, the
counterpart of `h2/`. `drive/memory.rs` is a third driver and public API (`App::exchange`), not a
part of the second.

**`runtime.rs`**: `App::request_timeout`, the wire, the line, the server, the task
set, `sse()` and the Unix listener `Local`. The task that `Server::run` spawns is a hundred lines of
closure with five places to return from. Make it a type, `Session`, with setup, handshake, serving
and upgrade as its steps. The blocking `Worker::run` has the same steps and could be read beside it.

**`sync.rs`**: permits and workers, leave to block, offloading, routes and their
documentation, and the pipe. The routes belong with `routes.rs`, the pipe in a file of its own.

**`concurrency.rs`** is a fair semaphore with a queue. Only the three conversions into `Reply` and
`io::Error` know of the web. The rest could be in a crate below. Its clock is a finding by itself:
`ManualQueueClock` is a second, public, hand-driven clock beside `straumr_base::time::Clock`, with a timer
queue of its own. It exists because the queue reads its clock with the line locked, and a foreign
clock must not run there. `Outbox` has solved the same problem ("each step is judged by a time that
was asked for before the lock was taken"). Do that here, take an `Arc<dyn Clock>`, and remove the
type.

**`local.rs`** is about sockets in the file system, with no web in it. It belongs beside the
listeners.

## STR-207 - Three words for what a parked connection waits for

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/streaming/`, and `src/` and `tests/` are those of the crate.*

`blocking::asks::Ask` (what the connection says), `park::Interest` of `src/blocking/` (what the poller takes) and
`park::Signals` (six bools that `Interest` expands into) describe one wait. `Exec::go`
translates the first into the second, and there the meanings shift: `Ask::Idle { room: true }`
becomes `Interest::Duplex`, which also hears calls, while `room: false` becomes `Interest::Input`,
which does not. `Duplex { input: false, room: false }` and `Called` differ only in whether a
notification counts, which neither name says.

One struct, `Wait { input, room, heeds: Calls | News | Both, times }`, made by the connection and
taken by the poller, removes two of the three and the translation. The outbox's `Room` and `Later`
are the one real special case (`pump`, `deferred`).

The loop that is repeated after each registration ("whoever came before the registration found
nobody to wake": once in `Exec::park`, once in `Pump::arm`) belongs in `Poller::park`, which
could take the check as an argument. Forgetting it is a lost wake-up, and that is hard to test.

## STR-208 - Tests of the web runtime

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/streaming/`, and `src/` and `tests/` are those of the crate.*

- **The set of drivers is defined over and over.** `enum Driver` or `enum Kind` with its own
  start-up code is in `tests/conformance.rs`, `tests/tls.rs`, `tests/established.rs`,
  `tests/failures/deadlines.rs`, and `tests/suite/{disconnect, streams, http2, refusals,
  making_room}.rs`. Others loop over `for tokio in [false, true]`. They do not cover the same
  drivers, and HTTP/2 is a separate suite, so a defect has fallen between two of them. Put one matrix into
  `tests/support`: server (Tokio, threads, a stream of one's own on either, memory) by protocol
  (HTTP/1.1, HTTP/2) by transport. A test then says what it *cannot* run on, as `Needs` in
  `conformance.rs` does.
- **The layout follows how the binaries came about.** `tests/suite/http2.rs` includes
  `../http2/*.rs` by `#[path]`, `threads.rs` includes `../threads/sessions.rs`, `web.rs`
  `../web/*.rs`, and so on, so each subject lives in two directories.
- **Names mislead.** `tests/suite/cancellation.rs` and `tests/suite/blocking.rs` are about the
  callback server, while the blocking web server is in `threads.rs`. `tests/runtime/moved_bodies.rs`
  tests the blocking server for the most part. `tests/http2/cancellation.rs` has a test of HTTP/1.1
  (`whoever_reads_a_body_over_http1_hears_that_the_time_is_up`).
  `streaming/h2/job/flow_control.rs` is a test module without saying so.
- **Unit tests of `h2` reach into the fields** of `Conn` (`conn.input = ..`, `conn.turns[3] = 3`).
  They pin the flags that STR-206 wants to replace. `Script` and
  `Conn::turn` are the better entry, and newer tests use them. Move the others over first, and the
  state machine can be changed afterwards.

## STR-211 - Doubled names in the web runtime

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/streaming/`, and `src/` and `tests/` are those of the crate.*

- **`Held::wake` in `runtime`** is a clone of `seat.handle`, which is public on the same struct.
- **`Exec::run`, `resume`, `go` and `advance`** are four names for one function with a bool.

## STR-216 - File errors count the root as component zero

In `crates/straumr-server/src/issues.rs`, `FileError::component` is a one-based
index with zero for the root. Make it `Option<NonZeroUsize>` or an enum with
a root variant. Carry the type through `web/files/disk.rs` and its publication
tests, and update the error display and diagnostic readers together.

## STR-218 - One account of what became of a reply

In `crates/straumr-server/src/streaming/reply.rs`, the caller inspects
`timed_out()`, `refusal()`, `error()` and `upload_failure()` without one place
saying which go together. Give `Reply` an outcome that distinguishes an answer,
a failure, a refusal and a timeout, with the upload failure beside it. Preserve
the difference between an original failure and a spoiled reply that the driver
reports in another phase. Check the combinations against `Trouble` and the
settlement and reporting paths before fixing the public vocabulary.

## STR-224 - Check upgrade requirements at setup

In `crates/straumr-server/src/streaming/reply.rs`, `Upgrade` names State, Tokio,
Takeover and Session. The wire can refuse an unsupported handoff only at the
request, with a 500. Establish a driver capability vocabulary in streaming
and a setup error. Check declared requirements on the finished application,
including mounted routes and layers, which can answer without a handler.
Decide how to enforce declarations for nested applications and dynamic
handlers. Keep the driver check for the actual reply and protocol. Assess a
typed key for state handed to callers of `serve_connection`.

## STR-225 - Separate reply settlement, sources and body failures in streaming

In `crates/straumr-server/src/streaming/reply.rs`, settlement still spans
`Trouble`, the upload decision and its callers. Give that policy one owner.
Separate trailers and their closing reader, empty writer checking, source
placement and handoff from the public reply construction API.

The callback server and streaming readers still share `BodyError` in
`src/failure.rs`, including content failures a callback cannot return.
Check a receive-only error wrapped by a web content failure against
`src/content.rs`, diagnostics and the conversions through I/O errors.

## STR-226 - Pass blocking mode with a read in streaming

In `crates/straumr-server/src/streaming/body.rs`, `Body::mode` is set by
`blocking()`, by `receive` under a Restore guard and by `web/multipart.rs`
under a Blocks guard. Make the read carry its mode through to
`Feed::poll_feed`. Cover blocking and async collection, multipart reads
and cancellation, then remove the field, setter and both guards together.

## STR-227 - Group web test binaries that own no process state

Check `crates/straumr-server/tests/{routes,router,content_coding,in_process,watch}.rs`
for consolidation under `tests/suite/web/`. They have explicit web-only
test targets in the crate manifest. Move the modules and remove those
targets together, keeping the feature coverage of the suite. Name the
request coding tests to pair with `response_coding.rs`.

## STR-265 - Fact and absence collapsed in public results

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `Resolver::settings() -> Result<Option<SystemSettings>>`: `None` is "the system has
  none" and also "this resolver does not consult the system".
- `Inner::named` returns
  `Result<Result<Vec<Route>, (PacDiscovery, PacUnreachable, Generation)>>`. That tuple
  deserves a name.
- `Snapshot::named: Option<Result<Named, Origin>>`, where `Err` is "unreadable" and its
  value repeats `settings.origin`.

## STR-331 - Bind the test harness filter and case in explicit child protocols

Multi-case reruns, changed environments and death tests still pass a harness
path and a case separately to `child::command`, `enter` and `complete` in
`crates/straumr-test-wait/src/child.rs`. The parent verifies both records
for a successful child. Carry the pair in one typed case through all three
calls and migrate the explicit callers together.

## STR-332 - Dates of test certificates

*Hunter `test-kit`; paths relative to `crates/`.*

`CHECK_AT` and `recent_check` hang on `UnixValidity` in `straumr-test-support/src/dates.rs` as associated items,
although they belong to `FIXTURE` and `recent_validity()` respectively. Methods on a value
(`FIXTURE.ordinary_instant()`, `recent.just_issued()`) would tie each instant to its interval.

## STR-334 - Give the test kit a directory

The test kit has a path glob in the lint rules now. Consider a single
testing directory for the family suite and test crates if that would also
let brokkr derive the package lists in the sweeps.

## STR-335 - Split the test kit by subject instead of by what Cargo allows

*Hunter `test-kit`; paths relative to `crates/`.*

Today's split is an effect of one constraint: a crate's unit tests must not link a second build of
that crate. So `test-wait` depends on nothing, `test-support` stands on `straumr-host` and
`straumr-diagnostics`, and `test-tls` on `straumr-tls`. The layering is right. Within it,
`test-support` has become the place for everything else, and `lib.rs` (693 lines) holds host
programs, environment variables, the OpenSSL version rule, skipping, scratch directories, proxy
variables, FIFOs, process descriptors and one SFTP constant.

By level:

- **`test-base`** (now `test-wait`, no workspace dependency). Waiting, guards, threads, children,
  wakes and paused time. Also what is there by accident of history in `test-support` and needs no
  workspace crate: host programs, scratch, environment inputs, skipping, `limits`, `compiler`, hex,
  random streams, dates, allocation counting, `freed`, `ClosedPort`, `Connection`, `head`. Then
  `straumr-base`, `straumr-diagnostics` and `straumr-host` get them too, which today they cannot use.
- **`test-support`** proper. Clocks, `Peer`, `Server`, observed events and thread roles, which need
  `straumr-host` or `straumr-diagnostics`.
- **`test-tls`**. Certificates, and the machine's trust (see below). Also one pair of client and
  server configurations: `family.rs`, `interrupted.rs`, `stuck.rs`, `signals.rs` (three times) and
  `straumr-ws/tests/support/tls.rs` each build one.
- **`test-peers`**, new, above the finished crates. An HTTP origin, a CONNECT and SOCKS proxy (now
  in `straumr-proxy/tests/support`, and a second `tunnel` in the family tests), an SFTP server (now
  in sftp's `common/peer.rs`), and stream adapters.

One path for each item. At present `patience` is both `straumr_test_support::patience` and
`straumr_test_wait::patience`, by hand-kept re-exports that leave out `look_until` and `until`, for
which the kit itself then reaches around the facade.

## STR-336 - Things of the test kit owned by the wrong crate

*Hunter `test-kit`; paths relative to `crates/`.*

- `HEIR_PAUSE` is part of the contract between `sftp_peer` and `sftp_process.rs`, but lives in
  `test-support`, because a test in `straumr-sftp/src/limits.rs` holds it against
  `straumr_host::process::LIVE_POLL_MAX`. That bound is public, so the test and the constant can move to
  `straumr-family-tests`, beside the peer. Only `sftp_process.rs` needs it.
- `machine.rs` and `pem.rs` reach upwards by path into `straumr-tls/testdata` and
  `straumr-crypto/testdata`, which are crates that depend on them. The macro `test_trust!` names
  `::straumr_tls` in a crate that does not know it. Shared fixtures should sit in the kit, and
  `test_trust` in `test-tls` as a function. `on_test_machine(name, ..)` together with an
  `assert!(is_test_machine())` at the use is a capability: let it hand a `TestMachine` to the
  closure, and let `system_trust` need one.

`limbo_json`, `survey_hosts` and `survey_groups` serve `straumr-tls` alone. The WebSocket suite
keeps its variables in its own `test_env.rs`, with a better `Setting` type. Take that type into the
kit and leave each variable with its suite.

## STR-339 - Four guards with overlapping duty

*Hunter `test-kit`; paths relative to `crates/`.*

`Guard`/`guarded` (interrupt, then abort), `Progress` (abort on a stalled phase), `watched` (on
another thread, leaves it behind) and `eventually` all answer "this takes too long". They differ in
what may be borrowed and what is left behind, which is a legitimate choice, but the choice is spread
over five module comments. `Guard` and `Progress` have separate watchdog threads and separate ends:
`Guard` panics first and aborts later, `Progress` aborts at once.

One `Watchdog` with `on_late(Interrupt | Abort)` and optional phases would hold both.
`stuck.rs` defines local `guarded` and `arrived` that shadow the kit's names with other signatures.
Rename them.

## STR-341 - Every user of the test kit runs `rustc` for one test

*Hunter `test-kit`; paths relative to `crates/`.*

**`compiler::check_sandy_bridge`** and `build.rs` run `rustc` when *any* user of `test-support` is
built, for one test of `straumr-crypto`. They belong there, or in a crate of their own.

## STR-342 - `observer` as a default feature forces a second name on the test kit

*Hunter `test-kit`; paths relative to `crates/`.*

**`observer` as a default feature** forces the workspace alias
`straumr-test-support-unobserved` and an `extern crate .. as ..` in each root of the bench. With
the observing part in a crate or module of its own, off by default, the alias goes.

## STR-343 - Fuzz inputs whose seeds still repeat the decoder layout

In `devtools/fuzz/src`, the positional settings in `http1.rs` and `heads.rs` and the
packed flags in `challenge.rs` are repeated in escaped seed bytes. The settings in
`tls_tunnel.rs`, `tls_signer.rs`, `tls_stream/script.rs` and `devtools/fuzz-ws/src/pool.rs`
have partial names but still have separate readers and seed encodings. Share each layout
between reading and writing. Check the existing bytes, including aliases and short inputs,
so that saved inputs keep their meaning.

## STR-349 - Units inside WebSocket fuzz observations

In `devtools/fuzz-ws/src`, the records `Did` and `Heard` still mix raw byte counts,
boundaries between calls and times in milliseconds. Model the boundaries separately
from inclusive call numbers, and carry the units through the calculations of what was
made and when. Check empty intervals and events at the same instant.

## STR-352 - Independent certificate readings and reusable fuzz references

The path judgement in `devtools/fuzz/src/path/reference.rs` gets names, dates, serials,
extensions and identifiers from the PKI implementation it judges. Read those fields
independently from DER. Key admission and verification of a single signature have
separate coverage.

Check which crate tests could share the private path judgement, TLS record and handshake
reader in `tls_wire.rs`, proxy challenges in `challenge.rs`, NTLM answer in `ntlm.rs`,
HTTP/2 observer in `http2/observer.rs` and request fields in `request.rs`.

## STR-353 - Clock and wake contracts in simulated transports

Compare the clocks in `devtools/fuzz/src/{bodies,tls_signer}.rs` and
`devtools/fuzz-ws/src/{line,pump}.rs` with the hand clock in straumr-test-support.
Advancing time wakes parked tasks in some drivers and leaves them parked in others.
Make that choice explicit. The transport adapters and executors also differ in which
waker they retain, when they clear it and how they observe a stall. Document those
choices and share the adapters where those contracts coincide.

## STR-354 - Responsibilities within Conversation, hybrid shares and the WebSocket pump

Separate the peer state in `devtools/fuzz/src/tls_handshake.rs` from the observations
that `Conversation` keeps about the subject. In `pq.rs`, the two hybrid share targets
duplicate peer setup, find lengths by hand in `mutate_share` and check only for a panic.
Review their placement beside the handshake targets and the use of the shared wire reader.

In `devtools/fuzz-ws/src/pump.rs`, distinguish the exact model in `expected` from the
looser judgement in `has_a_reason` in the types that carry each through `Case`.

## STR-921 - Single tests stand between production items in most crates

A `#[test]` at the left margin of a file that is not named `tests.rs` or `*_tests.rs` is found in straumr-ws,
straumr-host and other crates. Some of those files are test modules under another name. In straumr-sftp there are
none, nor in straumr-pki, and the textlint `tests-in-modules` keeps it so. The same rule can take in the other crates one by one,
until its path is `crates/*/src/**/*.rs`.

## STR-922 - Tests find a phrase anywhere in a document outside their crate

Unit tests in several crates (crypto, http, proxy, ws, server, dial, tls) include a guide or a README and assert
that it contains a phrase. Another sentence with the same words keeps them green. `paragraph_with` in
`crates/straumr-host/src/tuning.rs` takes the one paragraph. It could go to straumr-test-support and serve all.

One of them reaches up the tree: `crates/straumr-dial/src/socket/tuning.rs` includes the README of straumr-http, a
consumer of dial, so the test needs that checkout even when dial is built alone. A family test can compare the
guide with the public defaults of dial.

## STR-924 - Test macro imports in crypto and PKI

`crates/straumr-crypto/src/lib.rs` and `crates/straumr-pki/src/lib.rs` use
`#[cfg_attr(test, macro_use(...))]` on `extern crate std`. Give the test macros their
own `#[cfg(test)]` extern crate item as in straumr-tls, then add a textlint against
test-conditional `macro_use`. Other test-conditional attributes include derives
and stricter lints that should stay.

## STR-925 - One `ConfigError` of straumr-pki serves two operations

`ConfigError` in `crates/straumr-pki/src/lib.rs` is returned by `ChainRules::new` (`pki/issuers.rs`) and by
`StapledCrl::check_for_server` (`pki/crls.rs`). A caller who checks a CRL has `IssuerConflict` to handle, and one
who compiles issuer rules has the two CRL variants. Neither can happen. A type for each would take the impossible
cases out of straumr-tls, which matches all of them in `tls/policy.rs`.

## STR-926 - The engine and the driver of straumr-ws share names

`Session` is the output side of a connection in `crates/straumr-ws/src/engine/conn/send.rs` and the public session
in `driver/mod.rs`. `Delivery` is a trait in `engine/conn/recv.rs` and an enum in `driver/mod.rs`. The names mean
different things.
