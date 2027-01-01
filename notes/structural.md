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

## STR-008 - Random sources in the TLS engines

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-tls/src/tls/`.*

`connection::ConfigRng` implements `EntropySource`, `RngCore` and `CryptoRng`. It owns the
diagnostic on a failed fill. A borrowed source already implements the latter two traits.
Decide whether to have the TLS engines hold the diagnostic source directly and borrow it for
each draw, removing their generator parameter where no mutable generator is needed. Keep the
diagnostic and the shared source passed to the handshake signer.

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

## STR-043 - `ident.rs` holds two different things

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

In `straumr-pki/src/ident.rs`, `ReferenceName`, `DnsName` and their parsing are a public vocabulary that other crates
use as well, such as `straumr-proxy` (`pac/wpad.rs`). The rest (`strip_trailing_dot`, `looks_like_ip_literal`,
`has_empty_dns_label`, `is_plain_host`, `ComparableHost`, `PresentedDns`) serves names found *in certificates*. They
are together because both are about DNS. The second group belongs in `x509`, as the constructor of a type.

## STR-044 - Signature policy, test builders and the PEM boundary

*Hunter `crypto-keys`; paths relative to `crates/`.*

- In `straumr-pki/src/signature_registry/mod.rs`, collect the two implementations of
  `SignaturePolicy` in a policy file and separate the tests. Replace the sorted
  `Vec<(AlgorithmId, Use)>` with masks indexed from the registry. Keep the RSA floor in
  equality and check chain permissions without building two vectors in `has_public_chains`.
- The policy and `signature_registry/limits.rs` both name `MAX_RSA_BITS`. Remove the duplicate
  name and its lint exception while retaining the check against the generation limit.
- Share the synthetic `rsa_key_of` fixture between PKI and TLS, keeping the two size policies
  explicit. Consolidate PSS parameter and SPKI fixtures across the two registries, X.509,
  crypto key tests and TLS presentation tests. Preserve the ability to encode malformed inputs.
- Evaluate moving PEM out of `straumr-crypto/src/der`. The current `der::Error::Pem` forwards
  the PEM message. A separate error would change the contract in `reference/error-model.md`
  and requires changes to X.509, key readers, lint paths and the fuzz inventory together.

## STR-047 - Whole elements, contents and tags in the crypto DER writer

In `straumr-crypto`, distinguish owned whole elements from contents and runs of elements, including
secret elements. Have algorithm parameters take a whole element without parsing encoder output again
(including in the PKI signer). Type the two arguments of `pkcs8::encode` so a secret cannot be
put in the algorithm slot. Constrain universal and context tags to encodable forms and the string
and unsigned writers to their tag sets. Separate fixed and variable parameter codecs in
`keys/identifier.rs` so only a fixed codec can call `fixed` and `check_fixed`.

## STR-049 - Handshake signers returning public keys

*Hunter `crypto-keys`; paths relative to `crates/straumr-tls/src/tls/`.*

`HandshakeSigner::public_key_spki() -> Option<Vec<u8>>` returns DER that `LocalSigner` encodes
from an `AnyPublicKey` and `Identity::with_signer` parses back. Returning a typed key moves the
parse into the device driver. Keep a failed read distinct from a signer without a readable
key, preserve the cause now carried by `IdentityError::SignerKey`, and retain the comparison
of the key and its PSS restrictions with the leaf.

## STR-050 - Locate key and DER failures and retain unknown identifiers

In `straumr-crypto`, distinguish reserved tags, integer encoding errors, bad BOOLEANs, unsorted
sets and field errors such as PKCS#8 version and PSS OID. Carry position and expected construct
through key loading. Separate unknown public key algorithms from unknown curves, preserving
their OIDs as typed data with bounded diagnostics. Preserve those distinctions in X.509 key errors.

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

## STR-077 - Name the path pool meter

In `straumr-pki/src/pki/mod.rs`, give `Collection` a name that identifies its role in
metering the search pool, such as `PoolMeter`, and change its callers together.

## STR-078 - Tests of trust

- Move the RSA generation and OpenSSL test in `straumr-pki/tests/pki/signing.rs` to crypto.
- In TLS separate live surveys and their SMTP client from loopback name tests. Keep crew limit
  tests grouped with driver tests and preserve the evidence script's link to abandoned checks.
- In PKI move search order and budget tests from `pki/issuers.rs` to search, and the diagnostic
  preservation tests in `pki/rule.rs` beside the errors. Exercise the shared path judge through
  built-in search and supplied paths from a common table. Share construction where the two
  cases need the same certificates, constraints, CRLs and staples.

## STR-079 - Work per handshake on platforms with many extra roots

Measure handshakes with up to 4096 extras on native Windows and macOS. Before sharing a
Windows extras store, demonstrate isolation from each call's peer chain, stapled responses
and mutable certificate properties under concurrent validation. Check collection order and
chain selection. On macOS establish a safe shared lifetime and thread contract for retained
SecCertificate objects before caching them. Re-read trust settings in every domain per check.
Compare expired pins, changed settings, errors and concurrent use on both native bindings.

## STR-148 - Shared HTTP/2 test peers and tests of both roles

The HTTP/2 unit tests of straumr-http-core still maintain role-specific peer adapters in
`h2/conn/client/tests.rs` and `h2/conn/server/tests.rs`. The fuzz and benchmark peers in
`devtools/fuzz/src/server/h2.rs`, `devtools/bench/src/server/load/h2.rs` and
`devtools/bench/src/http_client/peer_h2.rs` have their own scripts and event handling.
Identify the shared driver operations that can live alongside the independent frame and HPACK
readers in straumr-test-support, keeping access to private state in the unit tests.

The private flow, retirement and shutdown cases still live under each role. Move shared
expectations into tests that exercise both roles, including probe and shutdown behaviour.
The public model in `tests/http2.rs` covers windows, credit, stream counts and late frames.

## STR-160 - Carry the checked request target into the HTTP/1 writer

The client still loses the checked target at the boundary of
`straumr_http_core::h1::Request::new`. Add writer entry points in
`straumr-http-core/src/h1/request.rs` for checked origin and absolute forms.
Carry them through `straumr-http/src/session/http1.rs`, including a replacement
head after a change of proxy login. The path exposed to a router omits the
query and cannot substitute for either wire form.

Keep method restrictions and Host agreement in the core and validate raw
string inputs as before. HTTP/2 already consumes the authority and origin
form retained by `straumr_dial::OriginHost`.

## STR-165 - Files of the HTTP client with several jobs

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- `body.rs` has the public body, the prepared body, the length check, a pipe to a reader thread with
  its admission service, and multipart forms. Suggested: `body/{content,length,blocking,multipart}.rs`.
  The reader pipe is a second "run foreign blocking code on a thread and bring back result or panic"
  beside `offload::run`. It streams and the other does not, but what happens to a panic, to
  cancellation and to a refused thread should be decided once.
- `client/policy.rs` has admission, content negotiation, replay and redirects. Content negotiation is
  split further: `Plan` offers a coding, `Sent::decode` judges the status, `ResponsePlan::select`
  picks, `Download::length` refuses a coding. Move `Plan` to `decode/negotiation.rs`, with one object
  from offer to opened body.
- `client/config.rs` has the policy enums, the settings and the compilation into protocol limits.
- `limits.rs` has public units, public settings, defaults and private buffer sizes. The pool's tuning
  (`OFFER_TIME`, `HANDOVER_TIME`, `KNOWN_PATHS`, `KNOWN_PATH_BYTES`) and the pump's (`FAREWELL_*`,
  `PUMP_STEPS_PER_POLL`, `SHUTDOWN_STEPS`) are together in `tuning.rs`, while the pool's `EXCESS_TIME`
  is in `limits.rs`. Put each beside its user.
- `resume.rs` is generic for downloads. `parse_acknowledgement` is Google Drive's protocol and
  `next_expected` reads Microsoft Graph's `nextExpectedRanges` out of a `serde_json::Value`. Provider
  formats do not belong in the HTTP client. Keep the generic span and move those to an example or a
  crate of their own.
- `error/client.rs` also holds `InvariantSite` and `RequestBodyFailure`. Without them it would be about evidence alone.

## STR-166 - Two parallel request interfaces

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`Request` has fallible steps and `RequestBuilder` repeats ten of them without failing, then offers
`edit` for whatever was not repeated (`expect_continue`, `head_timeout`, `replay`, `redirects`,
`decoded_limit`, `never_index_target`). Every new request setting has to be decided three times:
field, step, builder. Also `Request::headers` is both a public field and a method.

Since compatibility is free, make the builder the one way to build, with every setting, and `Request`
the finished value with accessors.

## STR-167 - Tests of the HTTP client

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- Route scheduling, slot handoff and offers now have runtime-independent tests. The pool and dial
  driver tests still require Tokio. The blocking driver has no attendant and different timing.
- `tests/driver.rs` is a harness and a bag. `driver_policy` alone checks `Retry-After`, Graph offsets,
  resume validators, multipart names, a refused dial and reserved headers. The two resolver tests there
  belong with the socket tests. `tests/driver/redirects.rs` holds two tests about forward proxies and
  one about foreign evidence.
- The HTTP/2 `frame` helper is written out in `tests/{driver,protocols,replay,retired}.rs`. The copies
  are harmless. They do show that a scripted HTTP/2 peer is missing from the test crates, where there is
  one for HTTP/1.
- Several unit tests sit as bare `#[test]` functions between production items (`client.rs`,
  `client/history.rs`, `client/timing.rs`, `body/budget.rs`, `request.rs`, `error/client.rs`).
- Every file that sets a diagnostics observer needs its own binary, because the observer is
  process-wide. `straumr_diagnostics::gather` is per thread. If a client could be given an observer,
  those binaries would fold into `driver`, and applications with two clients would gain as well.

## STR-169 - A followed redirect usually costs an HTTP/1.1 connection

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**A followed redirect usually costs an HTTP/1.1 connection if its body is still coming.** `follow`
drops the reader. If the exchange is not over by then, `Hold::drop` cancels it and the engine's
`RESET` retires the connection. The next hop to the same origin dials again, with a TLS handshake.
Reading on for a small, bounded amount when the declared length is short would keep it. Redirects
whose body came with the head are not affected.

## STR-170 - Plain bodies yield for no reason

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**Plain bodies yield for no reason.** `decode::Bounded` returns `Pending` after every sixteen polls
and wakes itself. That exists so that a decoder cannot spin without output, yet `ResponsePlan::open`
puts it around every body except an exact range. `Reading::poll` then also polls the total timeout's
alarm, which can arm a timer. Count bytes for all bodies and yield only below a decoder.

## STR-171 - A queue that is full looks like a full disk

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**A queue that is full looks like a full disk.** `PoolFull` and every `Limit` become
`io::ErrorKind::QuotaExceeded`, as `Places` does. An application that copies a response to a file and
looks at the kind alone cannot tell the two apart. The payload can, so this is a remark about the
choice of kind.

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

## STR-213 - Media types

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

A media type is a `&str` or bytes everywhere, and each user has its own idea of validity:

| Site | What it accepts |
|---|---|
| `media::declared` | one field, two tokens, well-formed parameters |
| `Reply::compress_for` | first field, UTF-8, `str::trim` (Unicode whitespace), lower case, no token check |
| `Compression::worth_compressing` | whatever comes out of that, `"nonsense"` and `""` included |
| `files::ContentType::new`, taken by `Embedded::new` and `Directory::serve` | one well-formed media type |
| `Part::raw_content_type` | the raw text, honestly named |
| `Reply::json`, `sse::MEDIA_TYPE` | literals |

`field::essence` says in its comment that callers choose their own whitespace and validation policy. That
is the problem, stated. Outside the scope, `crates/straumr-http/src/resume.rs` and
`crates/straumr-proxy/src/pac/script/document.rs` split on `;` by hand for the same purpose.

Proposal: `MediaType` in http-core with `kind()`, `subtype()`, `suffix()`, `parameters()` and constants for
the well-known ones. `Embedded` and `Directory` take one, `worth_compressing` takes `&MediaType`, and the
parser in `media.rs` moves there.

## STR-215 - The wall clock as a loose argument

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Directory::serve(&head, raw, mime, now: Option<SystemTime>)` and `conditional::plan(.., now)` ask the
caller for `req.info().clocks.time()`. The compiler accepts `Some(SystemTime::now())`, which bypasses the
injected clock, and `None`, which silently disables a date form and the bound on `Last-Modified`.
`Embedded::serve` takes only the head, so the two kinds of files have different signatures for one job.

Proposal: `serve(&self, req: &Request, ..)` for both, and `conditional::plan` on a type that a request
gives. As an escape hatch, use a named `WallTime` that only `Clocks` mints.

## STR-216 - Zero as "none of them"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

Three error fields count from one and use zero for something else:

- `part` in `ContentError::Multipart` and `BodyError::MultipartLimit`: zero is "before the first delimiter".
- `FileError::component`: zero is the root.
- `JsonPosition::column`: zero is "ahead of the first".

A caller that branches has to have read the comment. Use `enum FormPlace { Preamble, Part(NonZeroUsize) }`
and the like.

## STR-217 - Bools that name a kind

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `ContentError::Json { malformed: bool, .. }` and `Path { malformed: bool }`: an enum
  `Fault { Malformed, Unexpected }`. `is_malformed` then has one source.
- `App::cors: bool` and `App::has_deadline: bool`: see STR-222 and BUG-083.
- `Rule { singleton: bool, quoted: bool }` in `forwarded.rs` is private and clear enough.

## STR-218 - Failures of the web layer that say too little to branch on

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `Directory::open` and `open_at` return a bare `ErrorKind::InvalidInput` for a relative root, a relative
  base, an absolute child and a Windows prefix. Four mistakes, one value, and no text at all. "The document
  root is not a directory" exists only as prose. A `RootError` fits beside `AssetError`.
- What became of a request is spread over `Reply::timed_out()`, `refusal()`, `error()` and
  `upload_failure()`, with no statement of which can occur together. A logging layer has to ask four
  questions in the right order. The private `Trouble` holds six fields for it. One
  `Reply::outcome() -> Outcome<'_>` (`Answered`, `Failed(..)`, `Refused(..)`, `TimedOut`), with the upload
  failure beside it, would do. It would also separate `error` from `spoiled`, which `error()` merges
  although `drive::tell` reports them in different phases.

## STR-219 - `forwarded` does not know `Peer`

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Policy::resolve(&head, peer: IpAddr)` needs an IP address. `ContextInfo::peer` is a `Peer`, which can be
`Unix`. A reverse proxy on a Unix socket is the most natural trusted proxy there is, and for it the
application must invent an address, presumably loopback, and then trust that address in its predicate. Take
`Peer`, and let the trust decision be made on it. `Policy::new` could then also be tied to a `ListenerId`, since the documentation demands one policy per listener.

## STR-221 - Shared HTTP grammar

The server keeps connection work in `streaming/` and dispatch and content policy in `web/`.
The question of shared grammar remains. The HTTP core already owns `EntityTag`, `HttpDate`
and `ContentCoding`. Check for other users of media types, ranges and coding preferences before
moving the rules that interpret those fields out of the server.

## STR-222 - `App` is assembled from five files, and its settings are special cases

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`App` has inherent methods in `app.rs`, `sync.rs`, `compress.rs`, `runtime.rs` and `drive.rs`. Its fields
are `routes`, `rewrites`, `cors: bool`, `has_deadline: bool`, `compression` and `workers`, and `App::serve`
is a hand-ordered sequence: rewrite, expectation, preflight, dispatch, settle, compress, report the
refusal, decorate. The order is right and well documented, but it lives in one function body with `#[cfg]`s
between the steps, and part of it (`decorate`) must be repeated by whoever makes a reply without the app:
`drive.rs` twice and `h2.rs` once.

- Make the outer steps a list of `Envelope`s with two hooks, `before(&head) -> Option<Reply>` and
  `after(Reply, &Remembered) -> Reply`, plus a mark saying whether the step also applies to answers the
  server makes itself. CORS and compression become two of them, the drivers call
  `app.finish_own_answer(response)`, and a second CORS policy does not need a second bool.
- `permissive_cors()` as a `bool` has room for one policy. If CORS stays, it wants a
  `Cors { origins, methods, credentials, .. }` that decides preflight and actual response together. They
  are now two functions that agree on `*` by each having the literal.

**Registration.** There are four kinds of handler (`route`, `blocking_route`, `sync_route`,
`collected_route`), each with a `try_` form, and all eight exist on `App` and on `Routes`: sixteen methods,
the first eight forwarding. With `typed` and `typed_blocking` the kinds multiply once more, which is why
`collected_route` needs the manual `req.body = body.into()` that the extractor documentation shows. Make
the kind a value instead:

```rust
routes.add(Method::POST, "/sum", LIMIT, collected(&few, typed(&state, sum)))?;
```

with `impl IntoHandler` for async closures and constructors `blocking(f)`, `limited(&few, f)` and
`collected(&few, f)`. One `add`, one panicking form, and `App` exposes `routes()` instead of forwarding.
`collected` then can put the received body back for a typed handler itself.

## STR-224 - `Upgrade` lists every driver

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`reply::Upgrade` has the variants `State`, `Tokio`, `Takeover` and `Session`, one per way that some driver
can take a connection, and each `Wire::takes` accepts one or two and gives back the rest, which ends in
`HandoffRefused` and a 500 on the first request. An application written for one server and moved to another
finds that out in production.

It cannot be known at registration what a handler will return. But a route can *say* that it upgrades:
`Route::upgrades(kind)`, or a handler constructor `takeover(f)` in the scheme of STR-222. Servers can then refuse
at setup, as they already do for `request_timeout`. The `State` variant is a protocol between
`Reply::upgrade` and `serve_connection` over `Box<dyn Any>`. A type parameter on a `Handoff<T>` key would
give the caller its type back.

## STR-225 - Files of the web layer doing several jobs

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- **`reply.rs`** (1397 lines): the reply type, the classification of errors into statuses, the policy for
  failed uploads (`settled`, `answer_upload`, `settle`), trailers and their driver-side reader (`Closing`),
  the way a writer that declared nothing is checked (`run_empty`), the sources of a body and where they run
  (`Source`, `Home`), and upgrades. The upload policy alone is worth a file: it is the subtlest rule in the
  layer (`replaced`, `deliberate`, `kept`), and its state is spread over `Trouble` and two callers.
- **`request.rs`**: public type, driver assembly, content-coding check.
- **`routes.rs`**: owns `CollectionLimits`, which is about bodies.
- **`app.rs`**: owns `vary` and the `Task` alias that many other files of the layer use.
- **`files.rs`** and `files/disk.rs`: the generic part (`Meta`, `Delivery`, `method_refusal`) is mixed with
  `Embedded`, and `disk.rs` begins with `use super::*`.
- **`src/failure.rs`**: `BodyFormat`, `Format`, `ContentError`, `MultipartLimit`, `MultipartProblem`,
  `JsonPosition`, `FieldError` and `DeclarationError` are types of the web layer that live at the crate root
  because `BodyError` holds them. The callback server can produce none of the content variants. A
  `BodyError` that is only about receiving (`Timeout`, `TooLarge`, `Peer`, `Io`, ..), wrapped by a web-level
  `ContentFailure`, would let `src/blocking.rs` return an error whose every variant can happen there.

## STR-226 - Blocking mode is state on the body, restored by two guards

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Body::mode` is set for good by `blocking()`, for one call by `receive` (with a `Restore` guard), and for one
call by `Multipart::wait` (with a `Blocks` guard). There is a test that cancelling restores it. The mode is a
property of *a read*, and `Feed::poll_feed` already takes it as an argument. Pass it down from
`Body::read(buf, mode)`, let `BlockingBody` and the two `_blocking` paths say `Blocking` and `AsyncRead` say
`Async`, and the field, both guards and the test go.

## STR-227 - Test layout of the web layer

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`tests/suite/main.rs` says that tests which own process state run separately. By that rule
`tests/routes.rs`, `tests/router.rs`, `tests/content_coding.rs` and `tests/in_process.rs` would belong in
the suite: none of them starts a server or touches process-wide state that I could find.

- `tests/suite/web.rs` pulls in `tests/web/*.rs` by `#[path]`, and those start with `use super::*`, so the
  imports and three helpers of one file are the environment of eight others.
- `tests/content_coding.rs` is about codings of *requests* and `tests/web/coding.rs` about codings of
  *replies*. Neither name says so.
- `tests/web/admission.rs` also holds handoffs, panics, shutdown and worker limits. `tests/web/requests.rs`
  holds sessions, events, the router, JSON and status conversions.
- Building a `RequestHead` by feeding a `ServerConn` is written out in `compress.rs` (six times),
  `conditional.rs`, `headers.rs`, `media.rs` and `tests/suite/web.rs`. `Request::build` or
  `OwnedRequestHead::build` does it in one line. This is mere repetition and harmless, but it shows that the
  test code has not taken up the newer API.

If STR-221 is done, give tests the same folders as the source.

## STR-228 - `Directory` reads the whole file for each request

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Publication::Local` hashes the selected file for every GET, HEAD, range and 304. This is documented. For a
large file and small ranges it is quadratic work for the client's convenience, and it is an easy way to make
the server read. Conditional and range requests are where a validator should *save* work. A small cache keyed
by device, inode, size, `mtime` and `ctime` in full resolution would keep the guarantee that the test
`equal_timestamps_and_sizes_do_not_identify_a_publication` is after, since `ctime` cannot be set back. The
platforms without one can go on hashing.

## STR-229 - Mistakes in a `Path<T>` show up at the first request

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`PathError::Route` means that the route and the type do not fit. `extract/path.rs` separates that carefully
from a bad value, and much of it (number of captures, their names, a scalar for two captures) depends on the
pattern alone. If `typed` handlers were registered as values (STR-222), registration could run each argument's
`check(&Pattern)` and fail at startup, where a duplicate route already does. `Request::param("id")` has the
same problem without any types: a typing mistake in the name is a `None` that examples `unwrap`.

## STR-265 - Fact and absence collapsed in public results

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `Resolver::settings() -> Result<Option<SystemSettings>>`: `None` is "the system has
  none" and also "this resolver does not consult the system".
- `Inner::named` returns
  `Result<Result<Vec<Route>, (PacDiscovery, PacUnreachable, Generation)>>`. That tuple
  deserves a name.
- `Snapshot::named: Option<Result<Named, Origin>>`, where `Err` is "unreadable" and its
  value repeats `settings.origin`.

## STR-331 - Host program names in benchmarks and explicit child protocols

Crate tests use HostTool and isolated_test! derives the exact harness filter.
Benchmarks in devtools/bench/src/{network,process,proxy/isolate,sftp/open,sftp/idle}.rs
still select programs by name. Convert the calls to HostTool and retire
require_path and require_peer from straumr-test-support.

Multi-case reruns, changed environments and death tests still pass a harness
path and a case to child::command, enter and complete. The parent verifies both
records for a successful child. A single typed case could carry that pair
through all three calls.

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

## STR-343 - The input of a fuzz target: layouts by byte offset

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

The same fact, "byte 13 modulo 6 chooses the gap", is written once in a decoder and once more as a
number in every seed that uses it.

| Where | Decoder | Seeds |
|---|---|---|
| `server.rs` | `self.0[13] % 6`, `self.0[1] % 3`, `self.0[1] / 3`, `self.0[2] % 8`, `self.0[2] / 8` | `(1, 2 + 3 * 0b11_1111)`, `(2, 8 * 4)`, `(14, 0)` in `h1.rs`, `h2.rs`, `talk.rs` |
| `forms.rs` | `Setup::small(at, scale)`, `cuts`, `short` | `&[(0, 4), (6, 27)]` |
| `fuzz-ws` `line.rs` | `Faults::read`, ten fields in order | `[3, 7, 0, 0, 5, 20, 0, 0, 0, 0]` in three files |
| `http1.rs`, `heads.rs` | `setup.map(usize::from)`, positional | escaped bytes |
| `challenge.rs` | `byte >> 3 & 3`, `byte >> 5 & 3` | `b"\xa7Basic..."` |
| `pool.rs`, `tls_tunnel.rs`, `tls_signer.rs` | flags and moduli | local constants, partly named |

Consequences:

- `line.rs::FAULTS = 10` is a hand count of what `Faults::read` consumes. Two targets pack unrelated
  settings into one byte so tightly that `server.rs` has to say "Not every pattern of the highest three
  can be had".
- The scale of time differs without a name: `Input::time` is 10 ms per unit, `Setup::rough` 4 ms,
  `Setup::time` 125 ms and then 5 s.
- `openings.rs::answered`, `losses.rs::seed` and `pump.rs::seed` each write the same `Faults` + answers +
  `Parts` format by hand.

`tls_stream/script.rs::encoding` is halfway there: canonical tags and a test. Its reader and its
constants are still two things.

Proposal: a small codec in the harness, where one declaration gives both directions:

```rust
trait Script: Sized { fn read(from: &mut Bytes) -> Self; fn write(&self, to: &mut Vec<u8>); }
```

Seeds become values (`Faults { breaks: Some(..), ..Faults::none() }.write()`), a test holds
`read(write(x)) == x` for every seed, and mutators can work on values. Existing corpora are local and may
be thrown away. The few regressions have to be converted by hand once.

## STR-344 - How a stream answers: a `u8` whose table is private to the engine and copied outside

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`Wire::answer` in `wire.rs` decides 0..=19 is yielded, 20..=39 put off, 40..=59 interrupted, 60..=159
short, and the rest whole. Two callers know this table and rewrite the bytes:

- `line.rs::Faults::wire`: `if *byte < 20 { *byte += 20 }`
- `pool.rs::pool`: the same loop, for the same reason

If someone rebalances the table, both go on compiling and quietly stop doing what they are for. Then
targets that must not see a yield get one, and report false hangs. Every `HOLDS`, `ANSWERS` and
`ALL_KINDS` constant in the seeds depends on the table as well.

Proposal: `Wire::new(Answers)`, with `Answers::from_bytes(&[u8])` in the engine, a method
`without_yields()`, and authored seeds that say `Held::PutOff` and not `25`. The enum `Cue` exists
already. The cyclic form should use it too.

## STR-345 - How a fuzz run ended

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

There are three vocabularies for one thing, all strings or stand-ins:

- `End` (enum) and `Failure` (enum) inside the engine;
- `"passed" | "expired" | "failed" | "seeds" | "error"`, as `&str` into `cli::terminal`, chosen in
  `cli::finish` **and** in `watchdog::timeout`;
- `"passed" | "failed" | "no result"` in the runner, spelt in `fuzz`, `entries`, `reuse`, `batch` and
  `main`.

`io::ErrorKind::InvalidData` carries "a seed is wrong" from `run.rs` to `cli.rs` (BUG-156). `replay` and
`minimise` flatten a typed `Failed` into `io::Error::other(format!(..))`, so neither can say to a
machine caller that a corpus file now fails, which is a finding and not an error.

Proposal: `enum Outcome { Passed, Expired, Failed(Reproducer), Seeds(..), Harness(io::Error) }`, one
function that prints it, one function that gives the exit code, for all three commands. In Python, a
`StrEnum` for result and for `uncommitted` (`yes`/`no`/`unknown`), and a dataclass for a row of the log.

## STR-346 - The checkpoint: a file format with sentinels

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`watchdog.rs` keeps the state of the worker in one `u64`: 0 is idle, `u64::MAX` is finished, anything
else is a running input. The frame behind it (seed flag, length, name, NUL, bytes) is written in
`Watch::input` and parsed in `timeout`. Make it `enum Checkpoint { Idle, Running { seq, seed, target,
input }, Finished }` with one `write` and one `read`. Then the missing arm of `monitor` in BUG-152 is visible.

## STR-347 - Which end is which in the TLS fuzz targets, as four different things

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

In the TLS targets the role is:

- `client: bool` in `Engine`, `Listener`, `Heard`, `Parties::of`, `finished12`, `RecordKey::tls12`,
  `Talk::{key, finished, largest}`, and in `said: Vec<(bool, Vec<u8>)>`;
- `serves: bool`, the **opposite** polarity, in `tls_signer.rs` and `tls_tunnel.rs`;
- `server: bool` in `tls_wire::verify_content`, opposite again and next to `client: bool` siblings;
- `enum Endpoint { Client, Server }` in `tls_stream/script.rs`.

So the code has `verify_content(!client, ..)` in `prove` and `verify_content(self.engine.client, ..)` in
`is_signed_by`. Both are right, and both must be worked out by the reader. `Keys::P256.parties().of(!serves)`
is another. In an oracle for authentication a swapped role is the worst mistake to make easy.

The version has the same problem: `tls13: bool` in `tls_wire`, `tls_tunnel` and `Engine`, but
`ProtocolVersion` in `tls_stream` and `Setup`.

Proposal: `enum Role { Client, Server }` with `peer()`, and `ProtocolVersion` throughout.

## STR-348 - Raw wire numbers that share a type

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

Fuzzers must be able to send any number, so a closed enum is wrong. Newtypes are not. In `tls_wire.rs`
the content type and the handshake type are both `u8`, and their values collide:

- `CHANGE_CIPHER_SPEC = 20` and `kind::FINISHED = 20`
- `HANDSHAKE = 22` and `kind::CERTIFICATE_STATUS = 22`

`wire::message(kind, body)` and `wire::plain(content, version, body)` take the first argument alike.
Transcripts are `(u8, Vec<u8>)` with a content type in front. Use `ContentType(u8)`, `MessageKind(u8)`,
`Extension(u16)` and `Scheme([u8; 2])`.

`Item.level: Option<Option<Level>>` belongs here too. The outer `None` means "whatever is due", the inner
one "a key that nobody has". That is `enum Protection { Due, At(Level), Foreign }`.

## STR-349 - Three units in one record (fuzz-ws)

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`line.rs`, `losses.rs`, `openings.rs` and `pump.rs` reason with call numbers (`usize`), byte counts
(`usize`) and milliseconds (`u64`):

- `read_by(calls, last) -> usize` takes a call and gives bytes; `read_of(calls, n) -> Option<usize>`
  takes bytes and gives a call;
- `Heard { before, before_calls, after, calls, ended: (usize, usize), at, .. }`;
- `Did { from, to, start, end, flushed }`, two calls, two times and one byte count.

These oracles are the subtlest code in the scope and are the hardest to review for exactly this reason.
Newtypes `CallNo`, `Bytes` and `Millis` would let the compiler check most of it. Milliseconds in `u64`
also exist only here: the wire below takes `Duration`, so every boundary converts. `SECOND` is a `u64` in
`openings.rs` and a `Duration` in `server.rs`.

## STR-350 - Marks of a fuzz target are strings

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

A mark is a `&'static str` that has to be spelt the same in the target, in `Seed::reaches`, in
`milestones.txt`, and for DER readers in `readers.rs`. A typo is caught when the seeds run, or as
`Failure::Unstated` in a fuzz run. An enum per target, declared in `Target`, moves that to the compiler,
and `readers.rs` could then name `keys::Mark::Pkcs1`. The stated purpose of `milestones.txt`, that
deleting a witness together with its mark must be noticed, is a fair one. It survives as a generated and
compared list. It need not be the place where names are defined.

## STR-351 - Two fuzz packages, split by history

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`fuzz/src/main.rs` says that `fuzz` has everything but `straumr-ws`, "which has its own package". It does
not hold:

- `http_pump` and `http_pool` in `fuzz-ws` test `straumr-http` and nothing of WebSocket;
- `bodies`, the other target for the same client, is in `fuzz`;
- the reason is `line.rs`: `Virtual`, `drive`, `Faults`, `Parts` and the call record live in `fuzz-ws`,
  and the pump needs them.

Meanwhile the three targets of one client find a hang in three ways, and `bodies` built its own clock and
idle detector.

Each package also has three names: `ws` for the runner, `fuzz-ws` as a directory, `straumr-ws-fuzz` for
Cargo. The `.cargo/config.toml` files are copies, as are the `brokkr.toml` files, and every list of
packages in the root `brokkr.toml` names both.

I would merge them into one package with modules by crate under test: `crypto/`, `tls/`, `http_core/`,
`http/`, `server/`, `proxy/`, `ws/`. What the split buys is a smaller instrumented build for WebSocket
runs and a finer source set for the reuse of logged passes. If the latter matters, the runner should
derive the sources per **target** and not per package. That would be a better rule than today's, where a
change to the server already invalidates the passes of every X.509 target.

## STR-352 - Second readings that still lean on the crate they judge

The judgement of paths in devtools/fuzz/src/path/reference.rs takes the names, dates, serial
number, extensions and identifiers of a certificate from straumr-tls, which it judges. It can
read them itself with the DER reader of straumr-crypto. That straumr-tls can read the certificate, the
admission of keys and the check of one signature can stay its own, since other targets have them.

server/talk.rs encodes its requests with the HPACK encoder of straumr-http-core, and
server.rs and straumr-test-http1 choose a protocol with `grammar::is_protocol`.

Still private to devtools/fuzz, where the tests of a crate could use them: the path judgement,
the TLS records and handshakes in tls_wire.rs, the proxy challenges in challenge.rs, the NTLM
answer in ntlm.rs, the observer in http2/observer.rs and the fields of requests in request.rs.

## STR-353 - The engine crate holds a transport, and depends on the code under test for it

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`fuzz-engine/src/wire.rs` is by far the largest file of the engine, and no other module of the engine uses it.
It is why the engine depends on `straumr-host` (`come_again`, `say_loss`), which is itself code that the
targets test. Take it out, into `straumr-test-wire`, with the rest of the simulation that every target
now builds for itself:

- **Clocks.** `Still` in `bodies.rs`, another `Still` in `tls_signer.rs`, `Virtual` in `line.rs`,
  `Counting` in `pump.rs`, and `HandClock` from `straumr-test-support` in `server.rs` and `forms.rs`.
  `HandClock::slip` moves the time **without** waking anybody and `Virtual::slip` moves it **and** wakes.
  Same name, opposite contract. `HandClock` with a parking mode could be the only one.
- **Executors.** `server.rs::run`, `forms.rs::arrive`, `tls_tunnel.rs::finish`,
  `tls_stream/asynchronous.rs::Tasks`, `line.rs::drive`, and the parked runtime of `bodies.rs`. Wake flags
  exist four times (`Woken` twice, `Flag` twice), and `forms.rs` imports the one of `server.rs`.
- **Trait adapters.** Around ten `AsyncRead`/`AsyncWrite`/`Read`/`Write` wrappers over `Wire`. The bodies
  are harmless duplicates. The bookkeeping in them, whose waker is kept and what clears it, is a decision,
  and only `tls_stream` says what it is ("Keeps the last waker of each direction").

The crates' own tests hand-write scripted pipes many times over as well, in `straumr-ws`, `straumr-http`,
`straumr-tls`, `straumr-server`, `straumr-proxy` and `straumr-host`. A shared `Wire` would be of use there.

After that the engine is what its first paragraph says it is: mutate, run, count, keep.

## STR-354 - Files of the fuzzers that do several jobs

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- `server.rs` with `talk.rs`: a settings codec, a scripted transport, an application, an executor, and the
  checks. The application and the executor are the parts worth reading on their own.
- `tls_handshake.rs`, over 2000 lines: recorder, live peer, listener, judge, cut comparison, mutator and
  300 lines of seeds. `Conversation` has some thirty fields, half for the peer it plays and half for what
  it knows of the subject. Splitting it into `Peer` and `Ledger` is the seam. `contents` near the end is a
  second `Listener`, with its own handling of key changes, kept only because `Listener` asserts as it reads.
- `pq.rs`: three ML-DSA targets, two targets for a hybrid key share, a DRBG, and a second TLS peer
  setup beside `tls_peers.rs`. `mutate_share` finds lengths by hand (`wire[43]`, `at - 4`, `1665`) in the
  same package that has `tls_wire::extensions_at` and `end_with`. The two share targets belong with the
  handshakes. They also check nothing but the absence of a panic.
- `pump.rs`: the model in `expected` and the after-the-fact check in `has_a_reason` are two oracles for one
  question, one for exact time and one for loose. That is defensible, but they are interleaved through
  `Case`. Two types would show which rules hold where.

## STR-356 - The fuzz runner

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

It is careful code, and most of it exists to decide whether an old pass still counts. Two remarks:

- The log of passes is a Markdown table that is parsed, validated and appended to by the program. It is a
  database. Keep it as JSON lines and render the table.
- The engine is already the process supervisor. The runner parses its stdout for one tagged line. If the
  engine wrote the record itself, as a file given on the command line, there would be no protocol to test
  from both sides (`test_protocol.py`, and the re-entrant `runner_protocol` test in `cli.rs`), and BUG-152 would
  not have become "missing record".

## STR-358 - Coverage of the fuzzers counts the oracles

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- **Coverage counts the oracles.** Every crate in the build is instrumented, the references, the
  engine and third-party decoders among them, so "N of M edges" does not say much about the crate under
  test, and the corpus also grows by the edges of an oracle. A filter by crate (a rustc wrapper that leaves
  the flags off for others) would sharpen both.
- `run.rs` picks "the newer half" of the corpus with preference but gives no weight to rare edges, size or
  time. Fine for its size. Worth knowing before anyone concludes that a target has run dry.

## STR-362 - Distinguish a failed run from an unavailable measurement

The generated bench preflight handles argument domains and combinations as usage errors.
Platform and feature checks in devtools/bench/src/runtime.rs can return a distinct exit status.
The other failures in common.rs are still strings. A comparison cannot distinguish a bad
fixture, an unavailable host facility, a failed peer, a void measurement or a regression
without reading prose. Give the instrument structured failures and teach the runner to
distinguish them, including errors discovered after setup.

## STR-363 - Type protocol and role switches inside benchmark workloads

The catalog checks HTTP, TLS and driver choices on entry. Within devtools/bench/src,
server/load, server/idle and http_client still carry h2 and tls as bool and convert them
to names and ALPN bytes independently. Use a common HTTP version type for those
paths. Consider enums for the client and server roles and for window edges in
tls_stream/connect. The two roles, a protocol version and a window edge have different
meanings even when only two values are possible.

## STR-364 - A route of the proxy peer is a number, a string and a key

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`proxy/peer.rs` has `ROUTES: [&str; 5]`, `const DIRECT: usize = 0 ...` as indices into it, a separate list `SCALARS` with the same names
again (plain and with `warm_`), and `Reading::get(&str)`. `proxy/http.rs` and `down.rs`, `open.rs` and `tunnel.rs` pass `"connect"` and
`"direct"` as text. The six `u16` of `Ports` can be swapped freely, and `PORTS` lists them once more in the same order as an array.
Wanted: `enum Route`, `PerRoute<u64>`, `struct ProxyPort(u16)` and `OriginPort(u16)`.

## STR-365 - Counters become strings between two halves of one program

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`http_client/stats.rs` generates a typed `Counts` by macro, prints it, parses it back into `BTreeMap<String, u64>`, and all readers ask
`span.get("updates_stream")`, which panics on a typo. `Span::ENDPOINTS` lists as strings which counters are no differences and is kept apart from
the macro that defines them. The same binary is on both ends, and `serde_json` is a dependency already. Related positional tuples: `ws/wire.rs::Counts::now() -> [u64; 3]`,
`ws/rest.rs::Sums = [u64; 6]`, `server/idle.rs` `(usize, usize)` for entered and left, `Cell<(u64, u64)>` for handled and layers or
evictions in `reply.rs` and `connect.rs`, `chain_files(.., counts: [u32; 3])` in `fixtures.rs`.

## STR-366 - The phase machine is checked at run time only

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`Phases` panics if the calls come in the wrong order, and its comment says callbacks forced that. The callers then build their own
machines around it: `pki/web.rs::State { Ready, Running, Closed }` in a mutex, `ws/messages.rs::Window`, `serving.rs::Plan { opens, closes }`.
`Setup`, `Open` and `Closed` as separate values (consumed on transition; a callback holds `Option<Setup>`) make "finished without a window"
unrepresentable, and `Closed` would carry the duration, so that a derived rate cannot be taken from another clock.

## STR-367 - The size limit of a fixture is decided by its file name

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`common.rs::read_fixture` matches `manifest.json`, `crl.der | crls.der`, `roads.json` and everything else. The caller knows what it reads. A
`Fixture<Kind>` with the limit in the kind also gives the Rust side the thing TOML has: which files belong together.

## STR-370 - A runner of benches that owns the sequence

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

About forty workloads write out: parse, finish args, isolate, pin, observe, start phases, start peer, warm up, open, close, collect, finish peer, finish phases, put. The order
varies without a reason: `pki` and `sftp` start the phases before reading arguments, `crypto` between arguments and fixtures, `http_client` after isolation. So `setup_ms` is not
the same thing across families, and BUG-162 happened. `server/load/serving.rs::run(Plan)` shows what it looks like when it is owned once. The four benches on top of it are the
clearest in the crate. Generalize that.

## STR-371 - Peer control protocols during a running measurement

Roles, invocation checks, starting, reaping and step limits are shared in devtools/bench.
The load generator and WebSocket peer now accept only known fields of the expected type
when merging results. Protocols during a run remain local. HTTP client snapshots,
server readiness and release, proxy restarts and WebSocket phase messages use different
line and byte protocols. Assess a common typed control channel where it can preserve
the progress checks and keep control traffic outside the measured work.

## STR-372 - Boundaries between the bench families do not follow the seams

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- `http`/`http_client` are two client families with their own `Peer`, `Dialer`, `Wire`, `config` and `finish`; `http` also has two *server* benches (`http-reply`,
  `http-compress`) and a codec (`hpack-decode`). By seam: `http_client` (all client benches, on the independent origin, BUG-172), `server` (reply, compress, idle, load), and
  `codec` for `hpack-decode` with `sftp-decode --arm decoder`.
- `ws-idle` lives in `ws/idle.rs`, but in `benches-http.toml` and `benches/http/`; `server-idle` in `server/idle.rs`, but in the same two `http` places. A comment in
  `benches-ws.toml` points the reader to the other file.
- `server/load/cancel.rs` is in-memory and shares nothing with `load`, yet is Linux-only because the module is.
- TLS is split into `crypto` (sessions in memory) and `tls_stream` (drivers), which is a real seam, but the common half (identity, policies, pump: CON-206, CON-207) belongs to neither.
  `data.tls_identity` lies in `benches-crypto.toml` though three other families bind it.
- `--end early` in `http-cancel` (Tokio only, in rounds), `mode` in `server-connect`, `arm` in `sftp-decode` and `case` in `sftp-idle` are different benches behind one name: other parameters, other
  report keys, other defaults. With a registry they can be separate entries sharing code. The scripts would lose most of their conditional checks.

## STR-373 - `common.rs` of the benches and the library split

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`common.rs` holds the frame format, FIFO markers, phases, quantiles, a parser of peer counters, sample budgets, observer checks, fixture reading with its limits, scratch directories
and `write_new`. Suggested: `record`, `window` (phases, markers, `alloc`), `stats` (rank, latencies, histogram, from `server/load/stats.rs` too), `fixture` (reading, manifests, `KeyKind`,
`TlsFixture`), `peer` (`process`, STR-371), `isolation` (`network` and `proxy/isolate`), `host` (`procfs`, `pin`). `lib.rs` exists only for the fixture author, so `process`, `network` and the rest are
compiled into the binary, and modules reach the library both as `crate::common` and as `straumr_bench::procfs`. Put everything but the workloads into the library.

`server/idle.rs` (926 lines) is five things: plan, three servers, their handlers, a `/proc` sampler, the observation. The sampler and the server starters have siblings in `load/serving.rs` and
`http/reply.rs::Running`; these are three answers to "start a server of either kind and stop it".

## STR-374 - Fixtures of the benches have three homes, and their bindings repeat the layout

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- The committed inputs have three homes: `devtools/bench/fixtures`, `benches/http-client/fixtures` (the compressed forms of a file in the first) and `benches/proxy/*.pac`. Only the first is
  written, staged and validated by `straumr-fixtures`, and nothing ties `roads.json.gz` to `roads.json` before `http-decode` runs.
- The TOML bindings of the fixtures (well over a hundred `file =` entries with a table header each) repeat the directory layout that `fixtures.rs` creates. They can be projected from the generator's own table (STR-369).

## STR-375 - Tests of the benches follow the accident

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Many Rust tests here are named `peer_*` whether they concern a peer or not (`peer_ranks_agree_at_boundaries`, `peer_usage_is_distinct_from_runtime_failure`,
`peer_public_arithmetic_agrees`), apparently for a filter. The name says how they are selected, not what they check. The Lua tests mirror each script's copy of the argv. With STR-369 and STR-361 most become
unnecessary, and the test worth having becomes possible: run every registered bench in process with its smallest plan, for real, and hold the record against its declared contract. The
in-memory workloads (`crypto`, `pki`, `hpack-decode`, `http-compress`, `ws-*` and `tls-stream` in memory, `sftp-*` over `io`, `server-cancel`) need neither network nor namespaces for that and would take seconds.

## STR-376 - Smaller observations on the benches

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- `match` on strings after `args.choice` always ends in `_ =>` for the last choice (`"shake128"`, `"decapsulate"`, `"multipart"`, `"unread"`). A choice added to the list and not to the match runs the last arm
  under the new name. `ws/shape.rs::choices!` generates enum, parser and spelling together. Use that, or the table style of `KINDS`/`ENDS`, everywhere.
- `--identity` is bound also with `--tls no` in `http-*` and `server-*`. It changes nothing then, but splits runs that did the same into groups that do not pair.
- `tls_stream/idle.rs::certificates` splits concatenated DER with two-byte lengths only, `pki.rs::split_der` handles all lengths. Same job, different acceptance.
- `crypto.rs::count_records` and `tls_stream/transport.rs::Walker` both count TLS records. The first is quiet about a partial record.
- `tls_stream/connect.rs` reads all threads with `threads_with_prefix("")`. A function named for that would say it.
- `MOST_WORKERS = 4` in `tls-connect.lua` copies `WORKERS`, `TOLERANCE_MS` in `server-idle.lua` copies `TOLERANCE` ("As in the instrument").
- `http/clock.rs`, `sftp/open.rs::Counted` and `straumr-test-support::clock` each count timers. The first reports fired and cancelled ones, which the SFTP one could use: `timers_armed` alone was not enough for `http-idle`, as its header tells.

## STR-921 - Single tests stand between production items in most crates

A `#[test]` at the left margin of a file that is not named `tests.rs` or `*_tests.rs` is found in straumr-ws,
straumr-host and other crates. Some of those files are test modules under another name. In straumr-sftp there are
none, nor in straumr-pki, and the textlint `tests-in-modules` keeps it so. The same rule can take in the other crates one by one,
until its path is `crates/*/src/**/*.rs`.

