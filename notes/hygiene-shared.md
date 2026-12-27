# Hygiene findings: what crosses the crates

Everything whose fix touches more than one group of crates, or lands in
`straumr-time`, `straumr-diagnostics`, `straumr-test-support` or
`straumr-family-tests`. These fixes edit code that the other hygiene documents
also name.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

Since then the cryptography has become `straumr-crypto`. Where an entry gives paths relative to
`crates/straumr-tls/src/`, those of `algorithm_oid`, `bignum`, `cipher`, `cpu`, `ct`, `der`, `ec`, `hash`,
`jose`, `kdf`, `keys`, `mldsa`, `mlkem`, `rng`, `rsa` and `zeroize` are in `crates/straumr-crypto/src/`.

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

---

## SHR-005 - Events leave out whose they are and what one would need

*From `foundations`; paths relative to `crates/`.*
*What the events leave out.*

- `HttpDialFailed` has no fields. The caller of the event has an `Error` with a
  kind and a stage in hand (`Ticket::failed`). For a direct connection this is the only event of
  a failed dial that is not about TLS, so an operator sees that something could
  not be reached and not whether it was refused, unresolved, silent or local.
  `ProxyRouteFailed` has all that for a proxy.
- No client event says which connection it is about. `HttpConnectionRetired`,
  `HttpGoAway`, `HttpPingTimeout`, `HttpTlsFailed` and the `Ws*` and per-operation `Sftp*`
  events cannot be put together; only the server has an `id`. The README says
  events carry "connection IDs", without that restriction.
- `ServerAcceptRetry` drops the `listener` that `ListenerEvent::AcceptRetry` has;
  `ServerLingerLimit` and `ServerRejected` too have no listener, `ServerFailed` has one.
  `ServerPollWaitFailed` comes from two pollers and does not say which.
- `ServerRequestTimeout` has no id and no listener, and it is a 503 that the server
  gave.
- `HttpRetirement::PoolDropped` does not say why the entry was dropped (`Entry::drop` in `straumr-http/src/session.rs`).

Enforceable: that an event has an id, by construction: give the connection types a
`Reporter { id }` that `report!` requires. Not the rest.

*From `foundations`; paths relative to `crates/`.*

- `straumr-diagnostics/README.md`: "connection IDs", which only server events have.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*An event of the client cannot be tied to anything.*

The server identifies connections by `id`. None of the HTTP events has one, including
`HttpConnectionRetired`, `HttpDialFailed`, `HttpDialFailureReused`, `HttpOriginsEvicted`, `HttpGoAway`,
`HttpPingTimeout`, `HttpTlsFailed`, `HttpAlternateAddress`, `HttpRedirect`, `HttpDecodeRejected`,
`HttpLookupQueued`, `HttpInvariant` and `HttpReplay`.
With several connections at once, a `HttpGoAway`, a `HttpPingTimeout` and three `HttpConnectionRetired` do not
say which belongs to which. A host may not be printed, but a number may. `Slot` already has a unique `id` for
each connection of a client, and `Error` could give the same number to the caller.

Repair: `connection: u64` in every connection event and `Error::connection()`.

Enforce: a test in the diagnostics crate that lists the `Http` variants with a connection, by an exhaustive
match.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Identifiers that are at hand are left out.*

  - `Event::ServerAcceptRetry`: no `listener`, although the `ListenerEvent` it is made
    from has it.
  - `Event::ServerRejected`: no `listener` and no `total`.
  - `ListenerEvent::LingerLimit { id }`: no `peer` and no `listener`, unlike its three
    siblings, although `Whose::linger_limit` has both in `self`.
  - `ServerTaskPanicked`, `ServerStubFailed`, `ServerRequestTimeout`: no id at all.

  Fix: one `Whose`-like struct as a field of all events of a connection. Then a new variant
  cannot forget a part of it.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*Events without the identifiers needed to act on them.*

- `ServerRequestTimeout` has no fields. `req.info.id` and `req.info.listener` are in
  scope in the closure of `App::request_timeout` before `next.run(req)` takes the
  request. It is also not a `ListenerEvent`, so with `with_events` a server that
  times out every request looks healthy.
- `ServerEvicted { count }`. Both emitters (`Pressure::evict` in `runtime.rs`, and
  `accept_loop` in `blocking/listener.rs`) hold the list of ids and reduce it to its
  length.
- `ServerTaskPanicked` has no fields. The closure in `Server::run` gets a `JoinError`
  from a `JoinSet`, whose task id could be mapped to a connection.
- `ServerAcceptRetry { kind }` and `ServerRejected { id }` drop the `listener` that the
  `ListenerEvent` beside them has (`ListenerEvent::diagnostic` in `events.rs`, which is
  another hunter's).

Enforcement: partly. A test over `Event` that requires an `id`, `listener` or an
exemption for each `Server*` variant would hold it.

*From `ws`; paths relative to `crates/straumr-ws/`.*
*No event says which connection.*

None carries an identifier, though `WsFailed` gives the role. Two hundred lines of `WsFailed` say that it
happens and not to whom. The server's events have an `id`. `Connection` could carry an optional number, given by whoever
makes it and printed by its `Debug`, and a server could pass on the one it has. Enforced by: nothing. A lint
cannot tell which event needs one.

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*
*No event says which session.*

`SftpStarted` and `SftpEnded` have a session number. The other events lack it. With more than one session in a process,
"temporary file retained" and "process stop failed" cannot be assigned to anything.
`Session::identity` supplies the number from a process-wide counter.

Move: that number in the other events and as an accessor on `Sftp` and in the errors that end a
session. The process ID beside it for the process events.
Enforce: by the type. A tuple `SftpSession(u64)` that each variant has to take.

Bench: N/A

## SHR-006 - No event says which TLS failure ended a connection

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`straumr-tls` emits events for path-building steps, skipped CRLs, entropy, key logging and the choice of
TLS 1.2. It reports peer refusal and verifier limits, but has no general event for a failed handshake or stream. An application that uses
`TlsStream` directly, or the ureq connector, gets path rejections at `Debug` and no general failure report for an
alert from the peer, `NothingInCommon`, `OfferRefused`, `QuietLimit`, `PeerFlood`, `SignerFailed`,
`OwnSignatureInvalid`.

The crates above fill the gap separately, and lose what matters:

- straumr-http: `HttpTlsFailed { certificate: bool, kind: io::ErrorKind }` (`report_failure` in its `tls.rs`).
  Nearly every `tls::Error` of a stream is wrapped as `InvalidData`, so the usual event is
  `certificate: false, kind: InvalidData` for a peer alert, a signer that failed and a flood alike.
  It also does not say whether the origin or the proxy was meant (`TlsPeer` exists beside it), and the
  same event is used for a setting that could not be used before any dial (`TlsPolicy::client`).
- straumr-server: `ServerFailed { phase: Handshake, kind, .. }`, with the same `kind`.
- straumr-proxy: `ProxyOriginTlsFailed`, with the route and whether it timed out and nothing else of the
  failure, and `ProxyRouteFailure::ProxyTls`.

The facade says that events may have "numeric protocol codes", so an alert code is
allowed. `OwnSignatureInvalid`, which means that a signing device is faulty or has another key, is the
one an operator most needs to hear of, and it is an ordinary `InvalidData`.

Move: a closed `TlsFailure` in straumr-diagnostics (peer alert with code, certificate, nothing in common, limit,
truncated, signer, own signature, verifier unavailable, entropy, no time, other), made by one function in
`tls/error.rs` with an exhaustive match, as `Error::alert` and `client_fault` are. All three crates carry
it instead of `certificate: bool` and `kind`. Whether the TLS crate also emits it itself or leaves that
to the driver on top has to be decided once, or failures are reported twice.

Enforced by: the exhaustive match, so that a new `Error` variant does not compile without a class. That an event
is emitted at all needs a test per driver.

Bench: N/A

## SHR-008 - The observer cannot be handed in, so tests of events need workarounds

*From `foundations`; paths relative to `crates/`.*

`OBSERVER` is a process-wide `OnceLock<fn(Event)>`. Being a `fn` and set once, a
second test in the same binary cannot install one, and the state has to be a
`static`. The tests say so: "only observer in the unit test binary" in
straumr-server, a separate `tests/diagnostics.rs` in http, proxy, sftp, ws and tls, and the crate's
own `tests/log.rs`, "separate from tests that install an observer".

For events told on the thread of the test a process of its own is not needed: `straumr-tls/src/observed.rs`
installs one observer for the unit tests of that crate, which keeps the events of each thread apart and gives a
test those of one closure. The same helper in straumr-test-support would serve the other crates without a change
of straumr-diagnostics. It cannot hear events of other threads.

The contract "must not panic, must not call back into straumr" is on the caller's
word alone. `straumr-sftp/src/process.rs` goes to some length to call it without
locks. I did not check that every site does.

Move: a thread-scoped observer for tests (`with_observer(|e| ..., || work)`),
behind the `observer` feature, and an `Arc<dyn Fn(Event)>` for the global one.

Bench: N/A

## SHR-017 - Interrupted calls on a stream follow several rules

*From `foundations`; paths relative to `crates/`.*
*Interrupted reads and writes of a polled stream: three rules.*

- `straumr_time::poll_stream`: wake and return `Pending`, "giving the deadline a
  turn". Used by the sockets of http, proxy and ws dial.
- `straumr-tls/src/stream/asynchronous.rs`: `read_some` and the write loops
  `continue` at once, without bound.
- `straumr-ws/src/opening.rs`, `permit`: at once, but at most 64 calls a poll when there is a cutoff.
  The established driver: a budget of 64 too (`tuning::TURN` in `tokio/split.rs` and `permit`).

`reference/error-model.md` ("Streams") states the second one for everybody:
"`Interrupted` is dealt with inside, by making the call again at once." The rustdoc
of `poll_stream` says the opposite. For the built-in sockets it makes no
difference, since `poll_stream` is below. For a transport of the caller's that
keeps saying `Interrupted`, a TLS stream spins inside one poll, the executor's
thread is gone, and no `Cutoff::race` above ever gets its turn.

Move: decide on the bounded one, state it once in the error model, and give
`straumr-time` a small `Turns` budget for the drivers to use. tls has
`limits::ASYNC_POLL_BUDGET` for the handshake already.

Enforceable: textlint on `ErrorKind::Interrupted` in files that define a
`poll_` function is too crude. A family test with a transport that always says
`Interrupted`, driven under `Cutoff::race`, is the right check. ws has one for its
own opening.

*From `foundations`; paths relative to `crates/`.*

- `reference/error-model.md`, "Streams": `Interrupted` "at once", against
  `poll_stream` (SHR-017).

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*
*An interrupted call is repeated in six places.*

`transport::retry`, `retry` in `driver/tokio.rs`, `Shared::attempt`, `write_batch`, which does it
by hand between two calls of `attempt`, the loop in `driver/tokio/stderr.rs`, and
`straumr_time::poll_stream`, which is `retry` of the Tokio driver plus a rule about
timeouts.

They are not all the same. The blocking ones must look whether the session is over first,
and `write_batch` has to claim its bytes under a lock. But the one of the Tokio driver
is a copy, and it has diverged: `poll_stream` turns a `TimedOut` or `WouldBlock` of the
stream into `ConnectionAborted`, as `reference/error-model.md` demands under "Streams". A
stream given to `tokio::Sftp::from_io` whose connection the system gave up on ends there
as a `Failure` with a bare `TimedOut` in it. In this crate that is a cause and not a kind,
so the harm is small: a caller that looks for `TimedOut` in the chain takes the death of a
connection for a limit that ran out.

Move: `poll_stream` for the transport. For local sources and sinks, which are not that
stream, keep `retry` and say why.
Enforce: a textlint on `ErrorKind::Interrupted` in `src/` outside `transport.rs` and
`Shared::attempt`.

Bench: PARTLY - `brokkr bench tls-stream --driver tokio,futures-io --read-bytes 1` (wall, kv.ns_per_read) for a budget in the TLS loops, and `brokkr bench sftp-ops --driver tokio` (us_per_op) for `poll_stream` in place of `retry`. Neither has a transport that says `Interrupted`, so the spin itself does not show.

## SHR-022 - How often a wait looks up is chosen per site

*From `foundations`; paths relative to `crates/`.*

`straumr_time::sockets::SAMPLE` is 100 ms. The same question has other answers:
50 ms `SIGNER_WAIT_SLICE` in straumr-tls, 50 ms `CF_RUN_LOOP_SLICE` in straumr-proxy,
and 100 ms `TransportConfig::read_slice`, a literal that is not `SAMPLE`. The
pause for a stream that says it is ready and is not is `PACE` (10 ms) in
straumr-time and `PAUSE` (1 ms) in `straumr-server/src/time.rs`, `retry`, for the
same situation.

Move: use the two constants, or say at each site why it is another. Enforceable:
no, except by the constants being the only ones there.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*A 1 ms pause for a stream that lies, twice.*

`time::retry` has `const PAUSE` "for a stream that says it has to wait and does not".
`Outbox::room` has another `const PAUSE` "for a socket that says it has room and takes
nothing". Same value, same reason. The neighbouring case in `Crowd` uses
`straumr_time::sockets::PACE` instead.

Bench: PARTLY - `brokkr bench server-idle --server callback --state idle,sync`, `brokkr bench server-idle --server blocking --state sync,stalled` and, for the slice of a signer, `brokkr bench tls-connect --driver tokio --signer descriptor --wait-us 100000`. Read voluntary_switches_per_connection_s for the servers and signer_done_to_resume for the signer. Misses the macOS run loop, and the pauses for a stream that lies about being ready. See straumr#112.

## SHR-023 - Base64 and the civil calendar are written again

*From `foundations`; paths relative to `crates/`.*
*Base64 again.*

- Base64: `straumr_crypto::der::base64_encode`/`base64_decode` (public),
  `straumr-ws/src/keys.rs` (`encode_base64`, with its own alphabet), and the
  `base64` crate in straumr-http, straumr-proxy and straumr-server. Two
  hand-written encoders and a dependency for one alphabet. ws can say that it
  wants a fixed-size array without allocating; `is_opening_key` needs only the alphabet.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Two calendars and two Base64 encoders in the family.*

`x509/time.rs` and `straumr-http-core/src/date.rs` both have Hinnant's `days_from_civil` and `civil_from_days`, for `i64` and `i32` years. `straumr-crypto/src/der/pem.rs`
has Base64, `straumr-ws/src/keys.rs` its own encoder, and straumr-http, straumr-proxy and straumr-server depend on the `base64` crate.
straumr-tls and straumr-http-core do not depend on each other, and should not for this. straumr-tls does depend on
straumr-time, whose job is "what a timeout means". So for the calendar there is either a small home in straumr-time, or two copies with a reason.
Neither is a wrong answer today: both have tests. If they stay, the family tests could compare them over a range of days. That test is the enforcement.

*From `ws`; paths relative to `crates/straumr-ws/`.*

- `keys::encode_base64` with its own alphabet. straumr-crypto has an encoder for PEM and exports it, and three other
  crates use the `base64` crate. The check of the output size there is an `assert_eq!` at run time over a const
  generic, where a type for the two sizes that occur (16 to 24, 20 to 28) would need none.

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- The civil calendar is in `date.rs` and in `straumr-tls/src/x509/time.rs`, with the
  same names. `straumr-tls` cannot depend on this crate, so a copy is forced as
  long as there is no lower home. Both depend on, or could depend on, a small crate:
  `straumr-time` is under `straumr-tls` already, though its subject is timeouts.
  Nothing keeps the two in step; each has its own tests.

Bench: PARTLY - `brokkr bench ws-handshake --side client --transport memory` (us_per_handshake) has the encoder of straumr-ws, and `brokkr bench roots-load --source pem` (wall) the PEM decoder of straumr-crypto. Misses the users of the `base64` crate and both calendars by themselves.

## SHR-024 - Secrets are wiped with several strengths

*From `foundations`; paths relative to `crates/`.*
*Wiping secrets: three strengths.*

`straumr_crypto::Zeroizing` (volatile writes, a fence), `Secret` in
`straumr-sftp/src/ssh.rs` (the same by hand, with an `unsafe` block), and best
effort through `black_box` in `straumr-http-core/src/buffer.rs` (`zero`),
`h2/hpack/mod.rs`, `straumr-ws/src/conn/memory.rs` (`wipe_vec`), `conn/send.rs`,
`keys.rs`. The last group explains itself: these crates forbid `unsafe`. But ws has
straumr-crypto in every build and could use its volatile version from safe code for
the mask keys. `MaskGen::release` shows what a second copy costs: it fills the pool
with zeros and drops it without the `black_box` that `wipe`, ten lines above, uses for
the same buffer, so nothing keeps the compiler from removing those stores. The
same is true of the `pool.fill(0)` after a failed refill, though that one lives on.

Move: ws uses `straumr_crypto::Zeroizing`, and so can straumr-sftp, which depends on
straumr-crypto. Nothing keeps the copies in step.
Enforceable: textlint on `write_volatile` and `black_box` outside the owners.

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*Other crates wipe in their own ways.*

`straumr-ws` has `black_box` wipes in `keys.rs`, `conn/memory.rs` and `conn/send.rs`,
although it depends on `straumr-crypto`, whose `Zeroizing` is public. In
`MaskGen::release` the bytes are filled with zeros and freed with no barrier at
all, and on a failed refill filled with none, while `wipe` and `from_source` have one.
`straumr-http-core` has two forms (`buffer.rs`, `h2/hpack/mod.rs`), and
`straumr-sftp` its own volatile loop with its own `unsafe` (`ssh.rs`). straumr-http-core
does not depend on the cryptography, which is the reason for its copies.

Move: a small crate, or a module of an existing leaf crate, that holds the volatile
wipe, used by all. That also takes `unsafe` out of `straumr-sftp`'s `Secret`.

Enforceable: a textlint on `write_volatile|black_box` in `crates/*/src` with one
owner.

*From `ws`; paths relative to `crates/straumr-ws/`.*
*Base64 and wiping are the crate's own again.*

- Six wipes of its own: `MaskGen::from_source`, `wipe`, `release` and `next_key` in `keys.rs`, `wipe_vec` in
  `conn/memory.rs`, `Drop for DeferredPong` in `conn/send.rs`. They differ: `release` and the failed refill in
  `next_key` fill with zeros and have no `black_box`, and `release` frees the memory in the next line, which
  is the textbook store that an optimizer removes.

The rustdoc of `Connection::wipe` gives the reason: "a guaranteed wipe needs volatile writes, which need
`unsafe`, which this crate forbids". straumr-crypto exports `Zeroize` and `Zeroizing` with volatile writes, for a `Vec` with
its spare capacity too, and straumr-proxy uses them. The crate can have the guarantee without a line of
`unsafe`. The comment in `wipe_vec` is about speed, and a message buffer is wiped on every free, so measure:
theirs writes a word at a time.

Enforced by: a text rule on `black_box` in `src/` and one on the alphabet.

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*
*Volatile wiping, a second time, and only of the original.*

`Drop for Secret` is a copy of what straumr-crypto has in `zeroize.rs`, with `unsafe` of
its own, although the crate depends on straumr-crypto. `notes/todo.md` has it in its list of
unsafe code.

The template in `ValidatedSshConfig` holds a `Secret` and the prompts.
`ValidatedSshConfig::command` clones the template for each connect.
`SshCommand::render` copies the secret into the environment of the `Command`
for each spelling of the prompt. The wipe does not reach those copies or
the child's environment. Say so in `docs/security.md`.

Bench: PARTLY - `brokkr bench ws-messages --transport memory --size 1048576 --flow recv,send` (wall) for the message buffers, and `brokkr bench ws-messages --transport memory --flow send --side client --size 16 --send queued --depth 64` for the mask keys. The wipes of straumr-http-core are off by default and no bench turns them on, no bench uses the `Secret` of straumr-sftp, and whether a wipe really happens is for a test. See straumr#152.

## SHR-028 - PEM is split into blocks at many places, by different rules

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*A sound block with another label is reported as malformed.*

In `straumr-crypto/src/der/pem.rs`, `pem_decode` gives `der::Error::Pem` for a missing marker, an unexpected
label and invalid Base64 alike. A PKCS#8 private key handed to the SEC1 reader is therefore called
malformed PEM. Have the shared reader distinguish a complete block of another kind from broken framing
or Base64, and test both directions with SEC1 and PKCS#8 files. Keep the refusal in each typed reader.

*Labels of PEM, and five scanners for its markers.*

`"PRIVATE KEY"` is spelled in `straumr-crypto/src/ec/boxed.rs`, `straumr-crypto/src/ec/x25519.rs`, `straumr-crypto/src/rsa/codec.rs`, `straumr-crypto/src/keys/private.rs` (with the full header line again beside it),
and `straumr-server/src/tls.rs`; `"ENCRYPTED PRIVATE KEY"` in `pbes2.rs` and `straumr-crypto/src/keys/private.rs`; `"EC PRIVATE KEY"`, `"RSA PRIVATE KEY"`
and `"CERTIFICATE"` in both crates.

Worse is the finding of blocks, since `pem_decode` handles one block of one label:

- `der::pem_decode`: the marker anywhere, also in the middle of a line; a second one of the same label is an error;
- `AnyPrivateKey::from_pkcs8_pem`: `contains` of two full headers;
- `straumr-crypto/src/jose.rs::from_pem`: the text has to *start* with the RSA header, so a comment before a PKCS#1 key makes it look for PKCS#8;
- `roots.rs::add_file`: only a header at the start of a line, "a marker embedded in a broken header or a comment cannot start a
  new trust anchor";
- `straumr-server::tls::Identity::from_pem`: splits the chain at `END` lines and the key at `-----BEGIN `.

The rule that `roots.rs` thought through for trust anchors does not hold for certificates of an identity or for keys. And
"whatever private key is in this PEM" (PKCS#8, SEC1, PKCS#1) exists only in straumr-server, although `AnyPrivateKey` calls itself
the way to "load whatever key is in this file". Move: a sans-IO `pem::blocks(&str)` iterator of `(Label, Result<body>)` with the
rule of `roots.rs`, an `enum Label`, and `AnyPrivateKey::from_pem`. Enforce: yes, a text rule for `-----BEGIN` outside
`straumr-crypto/src/der/pem.rs`, tests skipped, over `crates/*/src`.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*PEM is split in `roots.rs`, beside the decoder.*

`native::add_file` has its own `BEGIN` and `END`, its own rule for where a block may start, and
then calls `der::pem_decode` for one block. `RootCertStore::add_pem` and `CrlStore::add_pem`
take exactly one block and refuse a document with two.

So nobody can load a bundle of private CAs from a string. The natural call,
`add_pem(bundle)`, fails with "the trust anchor is not a usable certificate", caused by a bare
PEM error. The tolerant reader exists and is out of reach unless the bundle is a file.

The `tls-x509` reading lists the scanners of markers. From this side the wish is
a public `add_pem_bundle(&str) -> report`, on the one iterator over blocks that `add_file` would
use as well.

Enforce: a textlint on `-----BEGIN ` outside `straumr-crypto/src/der/pem.rs`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*PEM labels are literals at every use.*

`"PRIVATE KEY"` is spelled in `straumr-crypto/src/rsa/codec.rs`, `straumr-crypto/src/ec/boxed.rs`,
`straumr-crypto/src/ec/x25519.rs` and `straumr-crypto/src/keys/private.rs`. The RSA and EC codecs
also repeat `"RSA PRIVATE KEY"` and `"EC PRIVATE KEY"` respectively.
`"ENCRYPTED PRIVATE KEY"` is a constant in `straumr-crypto/src/der/pkcs8/pbes2.rs` and a literal in
`straumr-crypto/src/keys/private.rs`. Some labels are constants already (`PUBLIC_LABEL` in
`straumr-crypto/src/rsa/codec.rs`, `SPKI_LABEL` in `straumr-crypto/src/keys/public.rs`).

The rule for recognising a document has already diverged:

- `Ps256Signer::from_pem` (`jose.rs`) decides with
  `trim_start().starts_with("-----BEGIN RSA PRIVATE KEY-----")`.
- `AnyPrivateKey::from_pkcs8_pem` uses `contains`.
- `pem_decode` uses `find`, so it allows text before the first boundary.

A PKCS#1 file with a comment above the key therefore loads through
`BoxedRsaPrivateKey::from_pkcs1_pem` and fails through `Ps256Signer::from_pem`,
which takes it for PKCS#8 and reports a bare PEM error.

An enum `PemLabel` taken by `pem_encode` and `pem_decode`, and one `pem_kind(text)`
in `der`, would fix both. Enforceable by the signature, or by a text rule on
`"[A-Z ]*PRIVATE KEY"` outside `straumr-crypto/src/der/pem.rs`.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*The PEM grammar of a chain is parsed here.*

`Identity::from_pem` splits on
`-----END CERTIFICATE-----` and selects key labels itself, since `pem_decode` in
`straumr-crypto` takes one block. `RootCertStore::add_pem` of `straumr-tls` takes one certificate as well, so
whoever has a bundle of roots has to write the same split again. An iterator over blocks belongs
in `der/pem.rs`, for both.

Bench: PARTLY - `brokkr bench roots-load --source pem,directory` (wall) has the splitter of `roots.rs`, so it shows what one shared iterator costs. Misses `Identity::from_pem` and the PEM forms of keys; key-load takes DER.

## SHR-032 - Names in `straumr-time` that collide, and hidden API that nothing compares

*From `foundations`; paths relative to `crates/`.*

- `Limit`, "which of two limits came first", stands beside `Limit` in straumr-sftp and `Limits` in http-core. `Waits`,
  the mark of a transport, stands beside `straumr_http::socket::Waits`, which hears what a dial waits for, and straumr-ws
  and straumr-proxy have both in reach. Either rename touches several crates at once.
- `sockets` is public and hidden from the documentation, and its siblings use it by a caret requirement. It promises
  the same as the visible API now. Nothing checks that before a release: a comparison of the public API that includes
  hidden items would.

Bench: N/A

## SHR-033 - Every crate's tests make clocks of their own

*From `foundations`; paths relative to `crates/`.*
*Clocks for tests.*

`HandClock` is the shared one. Beside it there are many implementations of `Clock` in
test code: `Manual(Mutex<Instant>)` with a sleep that never ends in
`straumr-time`, `straumr-http/src/client.rs`, `straumr-proxy` (`connector.rs`,
`logins.rs`, `work.rs`, `network.rs`, `testing.rs`, `pac/script/cache/tests.rs` more than once) and
`straumr-http/tests/driver.rs`; `Ticking` and `Leaping` in `straumr-http/src/client.rs`,
`socket.rs` and `straumr-ws/tests/async_driver.rs`; `Still`, `Jump`, `Slow`,
`Late`, `Behind`, `ManualClock`. Most are one of four behaviours: moved by hand
without waking, one step per reading, every sleep ready at once and recorded,
stopped. `HandClock` does the first (`slip`) and the last already.

`straumr-time` itself cannot use `straumr-test-support` without a dev-dependency
cycle, which cargo allows but the crate then compiles twice. That copy is forced.

Move: `HandClock::ticking(step)` and `HandClock::leaping()`, then delete.
Enforceable: textlint on `impl .*Clock for` in test code outside
`straumr-test-support` and `straumr-time`, with a marker for the odd ones.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*Ten hand-made clocks beside the one in the support crate.*

`straumr_test_support::HandClock` can be moved with and without waking. This crate still has: `TestClock`,
`Ticking` and `Manual` in `client.rs`, `Ticking` and `Leaping` in `socket.rs`, `Still` in
`socket/connect.rs`, `Behind` in `transport.rs`, `Script` in `session.rs`, `Manual` and `Recorder` in
`tests/driver.rs`.

`Manual` in `client.rs`, `Still` and `Behind` are a `HandClock` that nobody moves or that is moved by
`slip`. `Manual` in `tests/driver.rs` is a second implementation of it, with waiters released by a dropped
channel; the only thing it adds is a count for one deadline (`waiting_for`). `Ticking` is there twice, the
same but for one type path. `Leaping` is also in `straumr-time/src/clock.rs`. `Script` and `Recorder` do
something of their own. The other crates have several more of each kind.

Repair: `HandClock::waiting_until(at) -> usize`, and `Ticking` and `Leaping` as modes of the support clock.

Enforce: a textlint on `impl .*Clock for` in tests, with a list of owners, as `test-environment-owners` does.

Bench: N/A

## SHR-034 - Test peers, identities and their dates are set up again in each file

*From `foundations`; paths relative to `crates/`.*
*The same loopback peers, five times.*

- A self-signed `localhost` identity with its trust: `identity` in
  `straumr-proxy/tests/support/mod.rs` and `straumr-ws/tests/dial.rs` are the same
  function to the letter. `straumr-http/tests/tls_errors.rs`,
  `straumr-family-tests/tests/stuck.rs` (`configs`), `straumr-server/tests/tls.rs`
  and `peers.rs`, `straumr-tls/tests/support/mod.rs` and `ureq_projects.rs` have
  close relatives. The validity (2024 to 2044 or 2045) is written out in well over a dozen
  places, with different end years.
- `serve` (a thread per connection, `Peer::new(socket, LIMIT)`): the same
  function in the same two files; a serving-once version in
  `straumr-http/tests/{driver,tls_errors}.rs`.
- Reading a head byte by byte up to the empty line: `head` or `read_head` in
  `straumr-family-tests/tests/errors.rs`, `straumr-http/tests/driver.rs`,
  `straumr-http/tests/tls_errors.rs`, `straumr-proxy/tests/support/mod.rs`
  (twice), `straumr-ws/tests/dial.rs`. They differ in what an early end does:
  return what there is, or panic.
- A `CONNECT` proxy: `tunnel` in `straumr-family-tests/tests/common`, `proxy` in
  `straumr-ws/tests/dial.rs`, the full one in straumr-proxy.

Move: `straumr_test_support::http` (`head`, `serve`, `serve_once`, `tunnel`) and a
`straumr-test-support` feature or second crate for the TLS identity. It
would depend on straumr-tls, which has test-support as a dev-dependency. That is
the cycle to weigh: a separate `straumr-test-tls`, unpublished, avoids it.
Enforceable: no, except the date by a textlint on `Time::utc\(204`.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*Validity periods of test certificates are written out everywhere, and expire.*

`Time::utc(2024, 1, 1, ..)` to 2034, 2044 or 2045 is written out in `tls/conn/tests/`, `stream/tests.rs` and `tests/`,
with at least three different ends. Tests that pin no `verification_time` go by the clock of the machine. Those
with 2034 begin to fail then, all at once, and on any machine whose clock is before 2024 today. Some tests are
right about it: `options.rs` has a `now()` of 2030 and pins it.

Move: `test_util::validity()` for unit tests and one in `tests/support`, and a pinned clock in the
configurations that the helpers build. `x509::Certificate::loopback_server` takes a `Validity`, so the helper can be a single
function. Enforced by: a textlint for `Time::utc(2024, 1, 1` outside the two helpers.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Test keys and dates are set up again in each file.*

`test_util::rsa_test_key_a` and `rsa_test_key_b` in `straumr-crypto/src/test_util.rs`, which the unit tests of straumr-tls
compile in by path, load the two RSA test keys. `x509/crl.rs` and `x509/ocsp.rs` each have `rsa_a` and `rsa_b`
with their own `include_str!`, `tls/pki/crls.rs` one more, and `tls/pki/revocation.rs` three inline. (`x509/sct.rs` calls the shared one, then encodes and decodes the
key to get a copy, though the type is `Clone`.) `fn validity()` from 2024 to 2034 is repeated in `x509/crl.rs`, `x509/ocsp.rs` and `x509/sct.rs`. Nobody compares it with the real clock as far as I saw, so
2034 is no deadline. Move: `test_util`. Enforce: yes, a text rule that, in the unit tests, `testdata/rsa2048_test_` occurs in `test_util.rs` only.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*The limit of 825 days on macOS is known to three test files.*

`crates/straumr-tls/tests/system.rs`, `system/tests.rs` and the tests of
`crates/straumr-http/src/tls.rs` each build "valid from yesterday for 90 days" and explain it
with macOS. `straumr-test-support` is the place for it. That crate would have to return plain
Unix seconds, so as not to depend on `straumr-tls`.

Enforce: no, short of review.

Bench: N/A

## SHR-035 - Many tests still choose their own patience

*From `foundations`; paths relative to `crates/`.*

`straumr_test_support` has `patience()`, set by `STRAUMR_TEST_PATIENCE`, with `watched`, `guarded` and `eventually` on top
of it. The guards of straumr-tls and the family tests use them. Many tests in straumr-server, straumr-proxy, straumr-sftp
and straumr-http still give `recv_timeout` a number of their own where they mean "long enough that only a hang
reaches it", and a slow machine cannot raise those.

Move: go through them, and leave alone each time that is what the test is about. A text rule would be noisy, for the same
reason.

Bench: N/A

## SHR-039 - Nothing says when a public error type is missing from the family's lists

*From `foundations`; paths relative to `crates/`.*

`straumr-family-tests/tests/errors.rs` lists every public error type by hand, and `straumr-server/src/lib.rs` a second
time for its own. A new type has two places to be forgotten in. A search of the sources is not enough, since it does not
see re-exports and features. Move: an `error!` macro that defines the assertion with the type, or a comparison with the
output of rustdoc.

Bench: N/A

## SHR-041 - A detached thread ends the process if its panic payload panics when dropped

*Paths relative to `crates/`. From reading, not run.*

Nobody joins a thread whose handle is let go, so the standard library drops what it returned or panicked with, and
aborts if that drop panics. It concerns each caller of `NamedThread::spawn` that keeps no handle: the threads `conn`
of `straumr-server/src/blocking/listener.rs`, under which handlers of the application run, `http` in
`straumr-http/src/session/home.rs`, `aside` and `pac` of straumr-proxy, `orphans` and the drivers of straumr-sftp.
The Tokio driver of the server and whatever catches a panic itself are right. It takes a panic whose payload is the
application's own and panics when dropped.

Move: `NamedThread::spawn_detached` for work that returns nothing, which runs it within
`straumr_base::panics::contain`, and `spawn` only for threads that are joined. `thread-start-owner` in `brokkr.toml`
has one owner already. straumr-diagnostics does not depend on straumr-base today. The test has to be a process of its
own, whose survival is what it asserts.

Bench: N/A

## SHR-042 - Test comments point to unrelated tickets and unexplained review numbers

- In `straumr-tls/src/tls/`, `conn/tests/alerts.rs` cites "Issue #30" twice and `tests/options.rs`
  cites #85, #89 and #84. Those numbers here concern a server upload, GOAWAY, error printing and
  HTTP/2 body readers respectively. None identifies the TLS behavior under test.
- In `straumr-http-core/tests/`, `alloc.rs` cites A-210, A-224 and A-220, and `head_only.rs` cites
  A-224. The labels give no way to find the reason for the checks.

Move: retain the behavior and rationale in each comment. Remove the labels and cover these forms in
the `no-audit-labels` comment rule in `brokkr.toml`, keeping unrelated terms such as SHA-224 clear.

Bench: N/A

## SHR-043 - Basic credentials survive in intermediate strings

`basic_authorization` in `straumr-proxy/src/auth/basic.rs` wipes the raw `user:password` pair. The
Base64 text of it, which `STANDARD.encode` returns, and the whole header value that `format!`
makes are strings of their own and are freed as they are. `set_sensitive` on the `HeaderValue` only
keeps it out of `Debug`.

Move: decide it together with SHR-024. Either encode into one buffer that is wiped, or say in
`docs/security.md` that the header value itself is not wiped.

Bench: N/A

## SHR-046 - What an observer may call is said in two ways

`set_observer` in `crates/straumr-diagnostics/src/lib.rs`, the README of that crate, the root README and
`docs/timeouts-and-errors.md` say that the observer must not call back into straumr. `docs/proxy-discovery.md` says that
an application logger that needs a proxy itself can use the same resolver. Nobody says which other calls are allowed,
say an HTTP request of a logger that ships its records: the other crates report while connections and handshakes wait.

Move: one rule in all of these places, which says what may be called and from which events.

Bench: N/A

## SHR-047 - A write to a bare Unix socket can wait for ever, in the client and for WebSockets

*Paths relative to `crates/`. The client and the other runtime from reading, not run.*

Linux tells nobody who waits for room on a Unix socket that the write side was shut down, or that the peer has shut
down reading and keeps the socket. The server's Tokio listeners are served over `web::runtime::UnixStream`
(`straumr-server/src/web/runtime/unix.rs`), which looks again. `connect_unix` in `straumr-http/src/socket/connect.rs`
returns the bare socket of Tokio or async-io, and a Tokio `WebSocket` of straumr-ws over a bare Unix socket that the
caller passes waits the same way. A timeout ends such a wait, where one is set.

Move: the type that looks again lives below all three, say in straumr-time, and each of them uses it.

Bench: N/A
