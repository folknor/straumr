# The error model: end state and landings

Settles `notes/errors.md` (ERR-1 to ERR-68) and the two reviews behind it. From
reading at `818a65b`, checked against `a394b1c`; nothing was run. Names of types and
methods are proposals, what they mean is the design. "Passed over" gives the rival
shapes and why they lost.

## 1. End state

### 1.1 Rules for every crate

1. **A kind or variant names one event and whose it was.** Two events that ask for
   different action are never one kind. Facts that go with many events (progress,
   origin, step, redirects) are accessors and never change the kind.
2. **No kind says whether to retry.** One predicate says that the HTTP request was not
   processed. Nothing in the model says that the operation may be repeated.
3. **What is not known is `None`.** No error starts out with a reassuring default.
4. **"Could not check" is not "refused", and a wrong setting is not the peer's
   fault.** A setting is used before the dial it belongs to.
5. **`Display` is a sentence about this layer. The cause is only in `source()`.**
6. **Our own errors neither print nor hold a rejected text, URL, credential or parser's
   message.** They say which field broke which rule. Exceptions, each documented:
   numbers, such as a limit out of range; the head of a refusal, held for deliberate
   access and never printed; local and remote paths that an SFTP operation works on, and what
   an SFTP server or `ssh` said, escaped and on one line when printed. A path given as a setting is no
   exception: the setting's name says which it is.
7. **A cause survives until the caller has it.** Nothing rebuilds an error from kind
   and text. What is reported twice keeps the original and names it as its source.
8. **A stream says "go on" in one way only.** A write or flush that can be made again
   gives `WouldBlock`. Any other error that comes out ends the stream, and `TimedOut` is
   then reported as `ConnectionAborted` with the original as its cause. A read that can
   be made again gives `WouldBlock` or `TimedOut`. `Interrupted` is handled inside. A
   reader that failed repeats its failure and never turns into a clean end.
9. **A set that can grow is `#[non_exhaustive]`.** Public concrete errors are `Send`
   and `Sync`, checked at compile time.

The crates keep their own error types. The parties at fault differ per crate, and
nearly every fault found is in a conversion between two of them.

### 1.2 Who owns what

Most counterexamples of the design discussion broke one of these.

| Fact | Owner | Consequence |
|---|---|---|
| Evidence that a request was not processed | the HTTP exchange (`Pipe`, `Progress`), set from the core's event for that stream | `Hop::failure` and `Response::failure` overwrite whatever an error brought along. No public constructor can claim it. An error of another request, returned by a body reader or a `ForwardProxy`, brings none |
| Whose TLS an error is about | whoever runs the TLS, or declares it on the `Transport` | no search through a chain decides it |
| Whether a wait can be repeated | the stream that waited | expressed by rule 8, never guessed from a system code |
| A request that changes something over SFTP | one record with its ticket, from admission until the reply | the error, a dropped call and the next operation all read that record |
| Reporting a server failure | the driver, which holds the event handle | a context only holds a weak one |

### 1.3 The decisions

**ERR-30, progress: `dispatch() -> Option<Dispatch>`.** `None` until the client sets
it. `From<io::Error>` stays, because `?` on a response being read needs it, but it only
recovers a wrapped `Error`. Anything else becomes the new kind `Io`, from outside the
client. The parsers in `resume.rs` keep the crate's error, with progress `None`. The
client's own uses of that conversion, as for `WriteZero` in `pump`, say `Transport`
themselves. Passed over: an error type of its own for the parsers, which leaves `?` on
foreign errors wrong; removing the conversion, which breaks `read_to_end(..)?`.

After a redirect `dispatch()` is the furthest that any request of the call came: the
client carries the best established progress over to the next hop, and never reports
less than `MaybeSent` there. A caller will compare it with `NotSent` before it sends a
POST again.

**ERR-31, certificates: one variant, `tls::Error::Certificate(CertificateError)`**, for
the ten that `is_certificate_error` lists. It has `reason()`, `position()`, `alert()`.

- The reason is the verifier's `PathError`, made public as a non-exhaustive
  `CertificateReason` with public parts. The handshake adds: another name, key not
  pinned, no certificate, OCSP with its cause, an unreadable stapled CRL with its
  `StoreError`, and `Verifier { alert, code }` for a verifier with nothing closer.
  `CertificateRejection` in straumr-diagnostics stays its copyable projection.
- The position counts from the leaf as the peer sent the chain, and is absent where no
  single certificate explains the failure. It is documented as evidence, since other
  certificates may be at fault too. `PathError::remember` keeps its precedence, ties
  included, and moves reason and position together.
- The alert is stored beside the reason and chosen where the error is made: Windows and
  the built-in verifier answer the same reason with different alerts today.
- The detail sits behind an `Arc`, with an assertion on the size of `tls::Error`.
- `CertificateVerifier::verify` returns `Refused(CertificateError)` or
  `Unavailable(cause)`: no clock reading, a missing name, a failed system call. The
  second becomes `tls::Error::VerifierUnavailable`, alert `internal_error`, not a
  certificate error. `From<tls::Error>` lets a verifier use `verify_server_with(..)?`
  and keep the reason. The hidden, overridable `check` goes; `run_certificate_verifier`
  is the only place that normalises an answer. Wire value 80 means unavailable there,
  while a closure alert is a refusal that is sent as `internal_error`.
- macOS and Windows map their codes to reasons and their own failures to `Unavailable`,
  operation by operation. What they accept does not change.
- `BadCertificate` goes. A refused identity of our own is a configuration error, and a
  handshake signature that does not verify is a signature error, neither one a
  certificate error.
- Two alerts are wrong today and are corrected (ERR-62). All others stay, but for the
  setup failures on macOS: `decode_error` for an empty server certificate and 113 for a
  bad OCSP staple are right since `c4feaf1`.

Passed over: an accessor beside the ten variants; a reason on `BadCertificate` alone,
which leaves the platforms apart.

**ERR-32, the TLS cause: provenance set where TLS runs.** The readers wanted an
accessor, and one also wanted the payload stored as the source. Neither a search
through the chain nor a second source is right: the error of a proxy's TLS can come up
through the origin's, and a failing upload can carry the TLS error of an unrelated
download. So:

- An `io::Error` whose direct payload is a `tls::Error` was made by exactly that TLS
  stream. Errors of the transport under it that look the same are wrapped, before the
  stream's own latch looks at them. `tls::Error::of(&io::Error)` looks at the direct
  payload and never further.
- An HTTP error is built from its real source, whatever type that is, and beside it the
  peer and a clone of the `tls::Error` that `of` found. `Error::from_tls(TlsPeer,
  io::Error)` is the short form if the I/O error is the source. `Direct` and `Unix` use
  that; the proxy adapter needs the long form, since its source is the proxy's error.
  Both are used at the handshake, never around the caller's factory. Custom connectors
  can use either.
- `Transport` gains `tls_peer: Option<TlsPeer>`, the owner of TLS errors that come
  directly from its stream. The pump and the WebSocket driver need it: plain HTTP
  through an `https://` proxy has the proxy's TLS under it, with a forward exchange or
  without.
- `straumr_http::Error::tls()`, and the same on the proxy's and the WebSocket errors,
  return what was recorded. `None` means that it is not known.

**ERR-33, HTTP kinds.** `ErrorKind`, non-exhaustive and still `Copy`:

| Kind | Event | Source |
|---|---|---|
| `Invalid` | the request or the configuration cannot be used; also a body that cannot be serialised | `InvalidSetting`, `ReservedHeader`, or a new `InvalidRequest` naming part and rule |
| `Limit(LimitKind)` | a limit was reached. The variant names the setting, so the budget records which bound won. Response heads and a full header map included | |
| `Local(LocalKind)` | this host: randomness, a socket, a lookup, a thread, or a broken invariant of ours, which no waiting repairs | the system's error; the engine's for an invariant |
| `TlsSetup` | the TLS policy gave no session for the origin or the proxy | the cause |
| `PoolFull(PoolLimit)` | no place: per host, per client, origins, or streams the server allows | |
| `ConnectionClosed` | the pooled connection ended before this request began on it | |
| `Connect` | lookup or dial failed, see `connect_stage()` | `socket::DialError` directly, the proxy's error through one |
| `OriginCertificate`, `OriginTls`, `ProxyCertificate`, `ProxyTls` | `tls()` has the reason | |
| `Proxy`, `ProxyAuthenticationRequired`, `ProxyAuthenticationRejected`, `ProxyRefused(status)`, `Socks(SocksReply)` | as now | the proxy's error |
| `ConnectTimeout`, `HeadTimeout`, `IdleTimeout`, `TotalTimeout`, `PingTimeout` | as now | |
| `Transport`, `Protocol`, `Truncated` | the connection broke; the peer broke HTTP, a reset of ours for that included; the answer ended early, over TLS too | |
| `Reset(code)`, `GoAway(code)` | the peer ended the stream, or the connection before it | |
| `RequestBody` | the caller's reader failed or had another length | the reader's error |
| `UploadCutShort` | a successful answer was complete before the upload was, on this side. It says nothing about how much the server took | |
| `Decode`, `Json`, `Resume` | the answer is not what it should be | a typed reason: line and column for JSON, short or long for a range. Never text of the body |
| `Io` | from outside the client | the error |

`NotSent`, `OriginLimit`, `Upload`, `Refused`, `Redirect`, `RedirectAfterDispatch`,
`RandomUnavailable` and `Spawn` go. What the two engines' `send` refuses is kept and
classified by its cause: a stream or connection that ended meanwhile, or a broken
invariant. It is never `RequestBody`. A final answer that comes while the core still
waits for a 100 is no failure: the refusal is told with the head, the upload stops, and
the answer goes on (ERR-65). `UploadCutShort` is judged when that answer is complete.

The core reports the cause of a reset (local, peer, or a GOAWAY with its code and last
stream) apart from whether the request was unprocessed: a stream above the last one
that had an interim response has the first and not the second. A later GOAWAY can
exclude more streams, so its code comes with each stream and not with the connection.

**ERR-34, redirects: the real kind.** One reader feared for the protection against a
wrong retry. It is worth having, and a kind is the wrong place for it, since `Refused`
tempts to retry whatever the README says. So `Refused` goes as well: what happened is
`Reset` or `GoAway`, and only `unprocessed()` speaks about it. A redirect that is not
followed returns the response, with new `RedirectRefusal` reasons for the cap, the
downgrade and the unusable `Location` (ERR-42). A target that `RequestPolicy::admit`
would refuse, such as one with credentials, is unusable too, and is found before the
response is given up.

A pinned download is the exception and comes first. `Download::expected` accepts a 206
that matches and nothing else, so neither a redirect nor a proxy's 407 ever reaches a
caller that appends to a file.

**ERR-35, retrying: a predicate and facts, no verdict.** `unprocessed()` is true for a
tracked request without an earlier redirect and without any response, of which nothing
was sent or which the peer refused by the core's own rule. "Not sent" and "refused" ask
for the same action, so a verdict with three values adds nothing. The rustdoc says that
it speaks of the HTTP request only, not of a CONNECT or a login before it, of side
effects of the body's reader, or of whether the body can be had again. Policy stays
with the caller. In addition `is_timeout()`, and `connection_reused() ->
Option<bool>`: another request had been admitted on the connection before this one,
recorded at admission and not at reservation.

**ERR-36, timeouts name step and budget.** HTTP's kinds name the budget.
`ConnectStage` gains `Pool`, and `Tcp` becomes `Dial`, for Unix sockets too. The proxy
has `Timeout { step, limit, shared_out }`: steps lookup, proxy dial, proxy TLS, login,
handshake, origin dial, origin TLS; the limit is the connector's or the caller's; the
flag says that a route's share of it ended the step. `judge`, `fallback` and
`marks_down` keep deciding by their own state. The server has
`BodyError::Timeout(UploadLimit)`, total or progress, recorded where the minimum is
taken, the total first if they are equal. The WebSocket dialler keeps the connector's
error behind its timeout.

**ERR-37, SFTP: `Error::Unconfirmed { operation, source }`.** The client keeps a record
of every admitted request that changes something, with its operands: remove, rmdir,
mkdir, rename, links, attributes, a write with offset, length and confirmed prefix, an
open that creates or truncates, fsync, and an explicit close.

- If the session ends before the reply, the error is made from the record. Replies that
  were already accepted are applied at the moment the session ends, before `die`
  freezes its records and before `last_words` is awaited. A confirmed rename on a
  session that then broke stays confirmed, and the session's failure is still told.
- A failure of `settle` belongs to the earlier work, not to this call. A request that
  `Session::request` refuses, as one that is too long, leaves no record.
- If a call is dropped, the next `settle` resolves the record before it abandons
  requests. `Client::unconfirmed()` shows it, and `close(self)` returns it. The next call
  is never blamed.
- The outcome of an exclusive creation belongs to one admitted open. Its cell, asked,
  created or refused, is made together with the record as soon as `Session::request` has
  given a ticket, before the first await, and the checkpoint and the record share it. So
  a reply that settles later reaches the checkpoint its owner still has, and a resumed
  upload goes on in the file it made.
  - The cell is bound to its path for good. Another path is `CheckpointMismatch`, at
    offset zero too. A reset lets go of the cell, and a new creation makes a new one. A
    checkpoint that was never used has none, so its clones are independent. Otherwise the
    confirmed creation of one file could let a clone truncate another that exists.
  - Whether to resume is decided after `settle`. An open that is still unresolved, as one
    of another live session, never permits an ordinary open for writing.
  - A checkpoint rebuilt from saved numbers has lost the link. With a positive offset or
    a confirmed creation it resumes as now. At offset zero without one, its open is tried
    exclusively again, and may fail if the file was created.
- Every ticket has one consumer. The tickets of `atomic.rs` are part of the mechanism.
- Transfers: data writes stay with the checkpoint. Creating, truncating, setting
  attributes, fsync and the closing close give `Unconfirmed`. `CommitUnknown` and
  `interrupted_upload` stay.

A variant and not an accessor, because only those who know of the problem ask an
accessor. Nothing is repeated automatically.

**ERR-38, server events: one channel for all drivers.** `with_events` on the Tokio
server takes the same bounded `SyncSender<ListenerEvent>`. `try_send` never blocks the
runtime, and what is dropped is counted once. The driver owns the handle, reports
handshakes, panics and terminal errors from it, and drops it at the end. A context has
a weak one. Standalone `serve_connection` takes an owning handle (ERR-55). The types
move from `blocking` to the crate root. Passed over: a callback, which runs the
application's code on the accept path.

**ERR-39, routes: `straumr_proxy::ConnectError`.** It holds the `Error`, the attempt it
belongs to if one was chosen (`Direct` or `Proxy(ProxyAddress)`), and the earlier
attempts with their errors. `ProxyAddress` is scheme, host and port. A `Proxy` still
holds credentials, whatever its `Debug` prints. The history travels with the opened
stream, so a failure of the origin's TLS or of a forward exchange has it. `connect*`,
`on_failure` and the HTTP adapter give it; `Handshake` and `drive`, which know no
route, keep `Error`.

**ERR-40, messages.** Rule 5. HTTP has a sentence per kind and stage, without the
origin: no other crate prints a host or URL, and `origin()` has it. No crate gets a
printer for the chain; the READMEs show the loop.

**ERR-41, growth.** Every type listed there, and the structs `Failure` and
`PipeFailure`. Closed on purpose: `Dispatch`, `HeadReadError`, `AlertLevel`, `Level`.

**Foreign sources in `Debug` (ERR-47).** `Debug` prints a source in full only if its
type is known to follow rule 6 all the way down: our own types, and an `io::Error`
without a custom payload. Any other is shown as opaque with its `io` kind, and
`source()` still gives it. A connector can attach a safe description to its source, as
the proxy adapter does, since straumr-http cannot know the proxy's type. Passed over:
printing everything with a warning in the rustdoc. A TLS factory's error with a URL in
it would reach a panic message of someone who never saw that URL.

### 1.4 The blocking streams

`TlsStream` keeps what the transport did not take, so `WouldBlock` on a write need not
end it. Four things are missing for that: it remembers a flush that is still owed; it
finishes owed output before a read waits for input, while decrypted data is still
handed out; taking a close or a key update is apart from flushing it, so a second call
goes on and queues nothing twice; and a read that fails while it writes an owed answer
follows the rule for writes. The contract is rule 8. straumr-ws applies it to every
stream. `is_timeout()` then tells the truth about an open connection; after an opening
that failed there is none left to go on with, and it only says why.

Who has to change with it:

- The asynchronous `TlsStream` converts a write's `TimedOut` too, in `drain_wire` and
  before the latch. Its reads drain owed output first, and the blocking stream of `dial`
  runs over it, so the error of a dead write would come out of a read as a tick.

- Two streams of ours give `TimedOut` for a write that can be made again, the dialled
  one in straumr-ws (`wait` in `dial.rs`) and the server's upgraded one. They say
  `WouldBlock` instead.
- `Heard` in straumr-proxy marks the errors of the proxy's socket with `Wire`, and
  `fault` reads that mark from the direct payload. `Heard` therefore converts a write's
  `TimedOut` itself, with `Wire` still the payload and the original inside it.
  Otherwise the route after a silent proxy would no longer be tried.
- The server's TLS transport gives `TimedOut` when it has given up, which is right. Its
  `accept` tells a late handshake by that kind and has to look at the cause.
- `Outbox::tell` recognises a failure it has seen by kind, expiry and code. After the
  conversion to `ConnectionAborted` that no longer matches, so the failure needs an
  identity that survives it. A session's own earlier failure must still win.
- The ureq connector flushes under the timeout for sending before it says that a
  request is sent (ERR-64), and keeps ureq's own timeout reason.

On Windows the system gives `TimedOut` for a socket timeout, and Microsoft calls the
socket indeterminate afterwards. A write that times out there ends the connection. For
reads the present warning stays: a blocking WebSocket that ticks by read timeouts
should use the stream of `dial`, whose deadline only abandons a poll.

### 1.5 The server and a bad body

`BodyError` becomes `Clone`, with its I/O error in an `Arc`, and is the payload of
every error a handler gets from a body, also when a failed upload or multipart reader
is asked again. Two variants are new. `Content(ContentError)` has the format, line and
column for JSON, and no text. `Unavailable` is a body that this side refused to hand
out, a 500 and no fault of the client.

`From<io::Error> for Reply` takes the status from that payload: 400 for content, 413
for limits, the peer error's own for framing, 408 for time, and `Io` and `Invariant` as
now. `NoWorker` stays a 503. Everything else is a 500, `InvalidData` included. A content
error says nothing about reuse: `drive` decides that by what was read.

A reply has two facts: what decided it, a request timeout for one, and the upload's
failure if there was one. The status is settled on the way out of each `Next::run`, by
the upload of the request that this layer passed on, and once more in `App::serve` by
the original one. An inner layer still cannot know what an outer one will do, so what
the client got is for the driver to report. `App::route` takes `Into<Reply>` like the
synchronous one.

`FailureCause` gains `Application`, for a reply's own source and its silence, and
`Tls`. It is decided at the operation and travels beside the error. The sink of a push
producer remembers its own failure, since the producer can replace or swallow it.

### 1.6 What stays

`PeerError` apart from `UsageError`. The proxy's fallback rules and the marks they rest
on. The core's rule for a refused stream. The conservative `MaybeSent` of failed writes
and of the total timeout. The shared dial failure without its callers' progress. The
marked expiry that alone permits a 408. Resumption: whatever a session was discarded
for still discards it. The PAC rulings in the ledger.

## 2. Landings

Serial. Each ends with `brokkr fmt` and a green `brokkr check`, corrects the rustdoc and
README text it makes untrue, updates every caller in the workspace, and removes its
entries from `notes/errors.md`. The sweeps for Windows and macOS belong to 2, 4, 6 and
7.

**1. Two leaks and a false end.** Done, but for the label of ERR-8, which moved to 4
because straumr-tls was being worked on. In straumr-sftp `InvalidConfig` has a setting
and a fault, the system's error as its source where there is one, and no value. `Spawn`
no longer has the program. In straumr-http a body's failure is decorated once and is what
every later read gives, `bytes_stream` ends after it, and `Debug` of a request or a
response has header names only.

**2. A stream that is over says so, and why.** Urgent. Spar.
- Closes ERR-6, ERR-24, ERR-56, ERR-64.
- Changes: section 1.4; replay with the original as source in straumr-tls, straumr-ws
  and the server's outbox. Cancellation, private expiry and system code survive it, and
  a replayed TLS error still answers `tls::Error::of`, which lands here with the mark
  for errors from below.
- Paths: straumr-tls `stream.rs`, `stream/`, `connector.rs`, `tls/error.rs`; straumr-ws
  `blocking.rs`, `ending.rs`, `error.rs`, `dial.rs`, `tests/blocking_driver.rs`;
  straumr-server `time.rs`, `tls/stream.rs`, `web/blocking.rs`, `web/outbox.rs`;
  straumr-proxy `connector.rs`.
- `test_blocking_timed_out_send_is_completed_by_flush` pins the old contract with a
  flush that gives `TimedOut` twice. It gives `WouldBlock` instead, and a `TimedOut`
  that ends the connection becomes a second case.
- Tests: a scripted transport with partial writes, `WouldBlock`, a drained queue with a
  blocked flush, a read straight after it, and a peer that answers only once the flush
  came; the same for close and key update; a WebSocket over it that flushes to the end;
  `TimedOut` on a write ends in one `ConnectionAborted` with its code; a TLS cause on
  the read and on the write side, first report and later ones; a dialled blocking
  WebSocket over TLS whose owed write fails during a read; ureq with a last record
  that blocks, and one that fails; a parked TLS session that passes its output timeout
  on, and one whose own failure came first; a proxy whose socket times out on a write
  during its TLS handshake is still `ProxyTlsFault::Transport`, with the same next route.
- Needs nothing. The server is being worked on for STR-330: do that first.

**3. HTTP claims only what it knows.** Urgent. Spar.
- Closes ERR-14, ERR-30, ERR-34, ERR-35, ERR-42, ERR-51; of ERR-20 the GOAWAY and the
  rustdoc of `Rejected`; of ERR-33 the pool kinds and `Reset`; the http-core half of
  ERR-7.
- Paths: straumr-http-core `h2/conn/`; straumr-http `error.rs`, `client.rs`,
  `client/policy.rs`, `client/pool.rs`, `session.rs`, `session/`, `resume.rs`;
  straumr-proxy `http.rs`, `pac/script.rs`; straumr-ws `dial.rs`.
- The fact that a response came is recorded before anything of it can fail: the forward
  hook and the header map run first today. Evidence is published before the failure.
  `judge` and `fetch` in `pac/script.rs` change together, as the one loses
  `RedirectAfterDispatch` and the other gets refused redirects as responses.
- Tests: streams 1, 3, 5, 7 with an interim head on 3 and a final one on 7, then two
  GOAWAYs, where only 5 is unprocessed and each excluded stream has the second one's
  code; the same with real resets; a stream limit lowered after the reservation; a
  refused request as the body reader of another POST, and as the error of a
  `ForwardProxy`; a 303 followed by a failed lookup is `Sent`; a redirected POST whose
  second hop is refused is not unprocessed; a pinned download that meets a redirect; a
  `Location` with credentials; the total timeout against the pump; a waiter behind a
  redirecting caller's dial.
- Needs 1. straumr-tls can be worked on meanwhile.

**4. A refused certificate says why, and which one.** Spar.
- Closes ERR-5, ERR-31, ERR-53, ERR-60, ERR-61, ERR-62, ERR-8, and the
  straumr-tls parts of ERR-7, ERR-40 and ERR-49.
- Paths: straumr-tls `tls/error.rs`, `tls/pki/`, `tls/config.rs`, `tls/codec/`,
  `tls/crypto/sign.rs`, `tls/conn/`, `tls/connection/`, `system/`, `roots.rs`, README,
  tests with limbo; straumr-diagnostics; and the callers in straumr-http, straumr-proxy,
  straumr-server, straumr-ws. The kinds of straumr-http keep their meaning until 5.
- `native::add_file` in `roots.rs` puts the label of an unsupported PEM block from the
  file into `Skipped.reason`. It says "unsupported PEM label" instead, with a marker
  test through `Skipped` and `into_result`.
- Tests: reason, role, version and verifier against the alert record that is sent;
  positions through deduplication and alternate paths; two candidate failures; an
  unavailable clock in all three verifiers; wire value 80 against a closure alert; a
  policy refusal against a bad signature; sessions that are still discarded; the size.
- Needs 2, for the replay. If STR-480 is worked, do it first: it makes the search return
  its path, which the position uses.

**5. HTTP keeps the cause and names the limit.** Spar.
- Closes ERR-15, ERR-16, ERR-32, ERR-33, ERR-43, ERR-47 for HTTP, proxy and WebSocket,
  ERR-58, ERR-65, the reader's kind in ERR-20, and ERR-40 for straumr-http.
- Building a session and its handshake are told apart at every place that has both, so
  that only the second one gets provenance. Moving the first before the dial is 6.
- Paths: straumr-http; straumr-http-core `client.rs`; straumr-proxy `connector.rs`,
  `http.rs`, `error.rs`, `pac/script.rs`; straumr-ws `dial.rs`, `error.rs`.
- Tests: the same cut-off body over HTTP and HTTPS; each limit alone, and equal limits;
  a body reader that fails before and after the first byte; what each engine's `send`
  can refuse; a continue timeout, then a good answer in parts, then a body reader that
  becomes ready; a TLS error of the proxy under the origin's TLS, under plain HTTP by
  forward and by CONNECT, and in an upload; a factory that fails with a certificate
  error; a client certificate refused over TLS 1.3; a marker in a foreign error nested
  in ours, through `Debug`.
- Needs 3 and 4.

**6. Dialling: whose failure, and before or after.** Spar.
- Closes ERR-18, ERR-19, ERR-23, ERR-44, `Tcp` and `Unix` in ERR-20, and the pool stage
  of ERR-36.
- Changes: `DialError` returns its `io::Error` as source and is itself the source of
  `Connect` on the direct path. The origin's session is built before the dial, through a
  proxy too. The proxy has `OriginNoRoute`, and the diagnostics a route failure for
  missing connectivity. `https` over `Tcp` is `Invalid`. The timeouts that the client
  makes itself, in `acquire`, `too_late` and `in_time`, get their stage.
- Paths: straumr-http `socket/connect.rs`, `transport.rs`, `tls.rs`, `client.rs`,
  `client/pool.rs`; straumr-proxy `connector.rs`, `error.rs`, `http.rs`,
  `pac/script.rs`; straumr-diagnostics; straumr-ws `dial.rs`.
- Tests: roots that do not load reach no listener, direct and proxied; no descriptors
  left is `Local` on both paths; a wait for the pool names its stage; a shared dial
  failure.
- `DialError::Silent` is there already: the system gave up waiting, for an address or
  the resolver. In straumr-proxy it stays `OriginDial` or `ProxyDial` with an I/O error of
  the kind `TimedOut`, which `judge` reads, and never becomes `Timeout`: that one is
  about a budget, and `marks_down` treats a shared one apart.
- Needs 5.

**7. The same event has the same name through a proxy.** Spar.
- Closes ERR-21, ERR-22, ERR-25, ERR-36 for proxy and WebSocket, ERR-39, ERR-50,
  ERR-52, ERR-57, ERR-63, ERR-66, and ERR-40 for both crates.
- Changes: `SocksReply` holds the version, and only recognised version 5 replies try
  another address. `drive` keeps the I/O error, tells a write of nothing from the peer's
  end, and remembers in the `Handshake` that a flush is owed. A login refused from memory says so: in `admit`, in the later check of
  the permit and in `ProxyConnector::check`. A provider that fails here has a cause and
  a verdict of its own and is not remembered. `HttpConnector` can hand a forward 407 to
  the caller as the response while the verdict is still recorded once. The adapter sets
  the stage from the error. `DialError` goes by kind first and keeps the error behind a
  timeout.
- Paths: straumr-proxy `connector.rs`, `error.rs`, `http.rs`, `drive.rs`, `forward.rs`,
  `logins.rs`, `auth/`, `handshake/`, `pac/script.rs`; straumr-http `error.rs`,
  straumr-ws `dial.rs`, straumr-family-tests.
- Tests: the same byte under both SOCKS versions, with the number of attempts; every
  dial failure direct and proxied side by side, `test_untrusted_certificates_are_refused`
  changed to expect one name; two routes that fail; a lookup that fails before a route
  is chosen, and a direct route that fails; a share that ends before the budget, and the
  proxy's health after it; a proxy that answers only after the second flush; a login
  counted once; a provider that fails in its first and
  in a later step.
- Needs 6.

**8. The server says whose body and whose failure.** Spar.
- Closes ERR-9, ERR-10, ERR-11, ERR-12, ERR-36 for the server, ERR-38, ERR-54, ERR-55,
  the server's halves of ERR-47 and ERR-49, and in ERR-13 all but `WalkError`.
- Paths: straumr-server, straumr-family-tests, `devtools/bench/src/http/`.
- Tests: one table over JSON, form and multipart, blocking and Tokio: content, limit,
  framing, time, a body taken away and the application's own `InvalidData`, against the
  status in a layer, the status on the wire and reuse; a multipart error with most of
  the body unread; a handler that swallows a failed upload; a failed upload followed by a
  request timeout; a layer that replaces the request; a source that fails, that falls
  silent, and a producer that swallows its sink's error; events of all drivers for the
  same faults; a context kept after shutdown.
- Needs 2 and 4, and STR-330, which is in `reply.rs`, `drive.rs` and `app.rs` now.

**9. SFTP says what is known.** Spar.
- Closes ERR-2, ERR-3, ERR-4, ERR-37, ERR-48, ERR-46, and ERR-40 for it.
- Changes: section 1.3, ERR-37. `Local` keeps the original error next to the operation,
  and `Debug` treats it by the rule for foreign sources. A request out of order is
  `Misuse` and leaves the session usable; a broken invariant is `Internal`; broken
  protocol has typed reasons. `HostKey` and `Connect` convert to `Other`. A connect
  timeout has what `ssh` had said by then, without waiting for more. Text from outside
  is escaped when it is printed, line breaks too.
- Paths: straumr-sftp, all of it.
- Tests: every operation cut off before admission, before the reply, and with the reply
  and a broken packet in one read; every call dropped at the same points; the atomic
  rename among them; an exclusive upload dropped after its open was admitted, confirmed
  or refused during the next call, and resumed from the same checkpoint at zero; clones
  made before and after that open, one of them used for another file that exists; an
  open that is refused before it is admitted; two dropped closes; a consuming close after a dropped mkdir; a
  sentinel error from a sink.
- Needs 1. Do STR-410 first, it changes the deadlines of the same functions. Can run
  beside 3 to 8.

**10. The rest, and the durable text.** Mechanical.
- Closes ERR-41 for whatever no landing touched, the rest of ERR-20 and of ERR-40.
- Adds the compile-time checks, one test in straumr-family-tests that sends the same
  causes through every adapter and pins kind, evidence, cause and text, and
  `reference/error-model.md` with sections 1.1 and 1.2. Then `notes/errors.md` and this
  file go.
- Needs all others, the independent fixes included.

**Independent fixes**, each mechanical, for whoever is in the crate: ERR-26 (ask the
logger for each level that `emit` uses), ERR-45 (a type for stored heads beside the one
for calls out of order), `WalkError` in ERR-13, ERR-68 (`Debug` of a `WsUrl` and
of a `ServerHandshake` without target). ERR-67 is done: `Debug` in straumr-http-core shows
names and lengths, and no value, target, reason phrase, payload or buffer.

## 3. Refused, with the evidence

- **ERR-60 as a fault.** `Connection::client` checks `ServerAuth::requires_name` before
  any verifier runs, so the branch is not reached. Landing 4 makes it a configuration
  error and leaves the reason there.
- **ERR-48 in part.** Paths and the server's words stay in SFTP messages. They are the
  only explanation there is ("Permission denied (publickey)"), and code, operation and
  path can be read one by one by whoever wants a summary.
- **The payload of an `io::Error` as an additional source** (one reader, ERR-32), and a
  search through the chain: see ERR-32.
- **A retry verdict** (one reader, ERR-35): see there. Automatic retries stay out.
- **The origin in HTTP's messages and a printer for chains** (ERR-40): see there.
- **Two reports for one failed upload** (second report, 7). Deliberate and explained in
  `drive`: the handler may have failed on something else after it.
- **`on_failure` does not hear of a request's total timeout** (second report, 8).
  Documented there. The connector is dropped and has no error to report.
- **`Clone` for the PBES2 error** (second report). Nothing replays or shares it, and that
  report itself advises against asking for `Clone` everywhere.

## 4. Where every finding went

| Entry | Landing | Entry | Landing | Entry | Landing |
|---|---|---|---|---|---|
| 1 | done | 22 | 7 | 43 | 5 |
| 2 | 9 | 23 | 6 | 44 | 6 |
| 3 | 9 | 24 | 2 | 45 | independent |
| 4 | 9 | 25 | 7 | 46 | 9 |
| 5 | 4 | 26 | independent | 47 | 5, 8 |
| 6 | 2 | 30 | 3 | 48 | 9, in part refused |
| 7 | 3, 4 | 31 | 4 | 49 | 4, 8 |
| 8 | 4 | 32 | 5 | 50 | 7 |
| 9 | 8 | 33 | 3, 5 | 51 | 3 |
| 10 | 8 | 34 | 3 | 52 | 7 |
| 11 | 8 | 35 | 3 | 53 | 4 |
| 12 | 8 | 36 | 6, 7, 8 | 54 | 8 |
| 13 | 8, independent | 37 | 9 | 55 | 8 |
| 14 | 3 | 38 | 8 | 56 | 2 |
| 15 | 5 | 39 | 7 | 57 | 7 |
| 16 | 5 | 40 | 4, 5, 7, 9, 10 | 58 | 5 |
| 17 | done | 41 | each, 10 | 59 | done |
| 18 | 6 | 42 | 3 | 60 | refused, 4 |
| 19 | 6 | 63 | 7 | 61 | 4 |
| 20 | 3, 5, 6, 10 | 64 | 2 | 62 | 4 |
| 21 | 7 | 65 | 5 | 66 | 7 |
| 67 | done | 68 | independent | | |

By the numbering of the reports. First report: 1 ERR-14; 2 ERR-9, 10; 3 ERR-31; 4
ERR-7, 32; 5 ERR-25; 6 ERR-6; 7 ERR-16, 33; 8 ERR-33; 9 ERR-11; 10 ERR-34, 42; 11
ERR-15; 12 ERR-18, 19; 13 ERR-40; 14 ERR-20, 33, 35; 15 ERR-2, 37, 46; 16 ERR-38; 17
ERR-36, 39; 18 ERR-41; 19 ERR-13, 20, 24, 43, 44, 45; its leaks ERR-9, 47, 48.

Second report: 1 ERR-1, 17, 47, 48; 2 ERR-5; 3 ERR-14, 30, 50, 51; 4 ERR-7, 19, 25, 32;
5 ERR-8, 31, 49, 53; 6 ERR-9, 13, 54; 7 ERR-11, 38, 55; 8 ERR-12, 22, 36, 57; 9 ERR-16,
33, 58; 10 ERR-21; 11 ERR-7, 20, 33; 12 ERR-4, 18, 23, 24, 56; 13 ERR-3, 46; 14 ERR-13,
26, 41; its look at bifrost ERR-52. ERR-59 to 66 came up during the design, ERR-67 and 68 in
landing 1, both independent.

## 5. bifrost

bifrost builds against this tree by path, so it breaks with each landing that changes a
type it matches. One change after landing 7 is the least work. By reading, it does not
compile against this tree today: see `ChainOnly` below.

- `crates/net/src/wire.rs`
  - `send_error`: `Unsent` is `error.unprocessed()`, everything else `InFlight`. Keep
    the guard on every conversion that drops the transmission state, as those to
    `InvalidRequest` and `ProxyAuthentication` do. `ProxyCertificate` joins the TLS
    kinds. `PoolFull` and `ConnectionClosed` stay retryable, and `TlsSetup` is not
    invalid input, since loading roots can fail for a moment. `Local` for a broken
    invariant is not retried. `body_error` stays `Acknowledged`.
  - `timeout` goes, for `is_timeout()`. `tls_message` goes, for `tls()`, with the EMS
    case kept through `redact`.
  - `Forward` goes, for the option of `HttpConnector`, and
    `forward_refusal_keeps_the_response_head` tests that option and the verdict. CONNECT
    stays separate.
  - `response_limit_does_not_erase_a_possible_commit` names the interim limit, and
    `ems_refusal_survives_proxy_and_io_wrapping` builds its error with its TLS cause
    and can no longer read progress off an error that no client made.
  - New test: an upload whose reader fails with an unrelated TLS error.
- `crates/net/src/request.rs`: bifrost follows redirects itself, so straumr sees two
  calls and may truthfully call the second one unprocessed. A new test proves that a
  POST that was answered with a 303 is not sent again when the request after it is
  refused. `transport_error_is_replayable` keeps leaving out proxy logins.
- `crates/net-core/src/tls.rs`
  - `TlsError::handshake` uses `tls::Error::of`. `protocol` keeps the certificate's
    reason, and an unavailable verifier is not `Certificate`.
  - `ChainOnly` calls `Config::verify_server_path`, which is gone, and reads
    `peer.chain`, which is private. The builder's hostname exemption replaces it, with
    the intended roots installed.
  - The error of explicit roots is typed. `tls/tests.rs` builds a textual one, and calls
    `Config::verify_server_path` too: it has to take the policy from the configuration
    and call that method on it, with a time.
- `crates/net/src/proxy.rs`: `tunnel_error` drives `Handshake` itself and keeps
  `straumr_proxy::Error`. `AuthenticationRejected` gains a field.
- `crates/net/src/test_support.rs`: a foreign `io::Error` becomes `Io`, no longer
  `Transport`.
- `crates/jmap`: `sync/error.rs` matches the WebSocket errors with wildcards. What a
  lost completion means in `client_ws.rs` does not change.
