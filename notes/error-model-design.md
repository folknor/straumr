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
| A request that changes something over SFTP | one entry in the client, from admission until the call that asked has returned | the error, a dropped call, the next operation and `close` all read that entry |
| Reporting a server failure | the driver, which holds the event handle, and a worker that still owes a report | a request only has a weak one, and a context none |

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

- `CertificateReason`, non-exhaustive, is the search's own reason made public. The
  handshake adds: another name, key not pinned, no certificate, an unreadable stapled
  CRL, and `Verifier { code }` for a verifier with nothing closer. What is behind a
  reason is its `source()`: `RejectedIssuerCandidate` has the reason of the issuer that
  was turned down, `OcspResponse(OcspRefusal)` its cause, `Malformed` the decoder's
  error unless only the system knows. `CertificateRejection` in straumr-diagnostics stays its copyable projection.
- The position counts from the leaf as the peer sent the chain. The check that finds a
  fault says which certificate it is about (`Fault` in `tls/pki/error.rs`), which need not
  be the one the search is at: an issuer without `cRLSign`, or with a key the policy
  refuses, is at fault itself. There is none for limits on the work as a whole, a policy
  failure and local anchors. In the built-in search `UnknownIssuer` has 0 if no other certificate and no anchor bears the
  name of the leaf's issuer, else none. It is evidence from one attempted path, and other
  certificates may be at fault too. `ocsp_position()` names the entry whose response it
  was. `Fault::remember` keeps the old precedence, ties included, and moves reason and
  evidence together. Only the outer reason ranks, and a limit is never nested.
- The alert is stored beside the reason and chosen where the error is made: Windows and
  the built-in verifier answer the same reason with different alerts.
- The detail sits behind an `Arc`, with an assertion on the size of `tls::Error`.
- `CertificateVerifier::verify` returns `Refused(CertificateError)` or
  `Unavailable(cause)`: no clock reading, a missing name, a failed system call. The
  second becomes `tls::Error::VerifierUnavailable`, alert `internal_error`, not a
  certificate error, equal only to itself. `From<tls::Error>` lets a verifier use
  `verify_server_with(..)?` and keep the reason. The hidden, overridable `check` is gone;
  `run_certificate_verifier` is the only place that tells a refusal from a check that
  could not be made. The wrapper of a platform verifier before it only makes an unknown
  issuer out as `SelfSigned`. An alert chosen as 80 means unavailable there, while a closure alert is a refusal that is sent as
  `internal_error`. What such an answer claimed is in `VerifierUnavailable::answer` and
  not in the chain of causes, since it is not established.
- macOS and Windows decide by their raw codes, as before, and translate once at the end.
  Their own failures are `Unavailable` with a `PlatformError`, operation by operation,
  and so are the codes with which macOS says that the evaluation itself failed. Its
  `errSecNotTrusted` stands for several faults, so it is `UnknownIssuer` only if the
  recorded exceptions say that the anchor is not trusted, and else the bare code. What
  is trusted does not change, but an intermediate that macOS could not be handed, which
  was skipped, now ends the check.
- `BadCertificate` is gone. A refused identity of our own is a configuration error. A
  handshake signature that does not verify is `DecryptError`, and one the policy refuses
  `DisallowedSignature`, neither one a certificate error.
- Alerts that changed: those two are `decrypt_error` in both versions, a missing client
  certificate is `handshake_failure` in TLS 1.2 (ERR-62), no certificate type in common is
  `unsupported_certificate`, and the failures on macOS are `internal_error`.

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
would refuse, such as one with credentials, has a reason of its own, `Inadmissible`,
since that is this client's policy and not the server's fault. It is found before the
response is given up: the redirect is admitted once, there.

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
`ConnectStage` has `Pool` and `Dial`, for Unix sockets too, and a total timeout has the
stage that it ended. The proxy
has `Timeout { step, limit, shared_out }`. The step is the last one that began in time:
choosing a route, a lookup or a connect to either side, the proxy's TLS, a login, the
handshake, the origin's TLS, which only `https` has. The limit is the connector's or the
caller's. The flag says that a route's share of it ended the step, and is fixed when the
share is made. `judge`, `fallback` and `marks_down` keep deciding by their own state. The server has
`BodyError::Timeout(UploadLimit)`, total or progress, recorded where the minimum is
taken, the total first if they are equal. Who finds the total over without having
waited says so, and the first to notice counts. The WebSocket dialler keeps the connector's
error behind its timeout, `Timeout { stage, source }`.

**ERR-37, SFTP: `Error::Unconfirmed { change, source }`.** As built in landing 9. The
client keeps a list of the changes asked for, each a `Mutation` with its operands.

- **An outcome stays in the client until the public call returns.** Not until the reply:
  a call still cleans up after it, and can be dropped there. Each public method runs
  between `Client::begin` and `Client::deliver`, and `deliver` removes the call's own
  entries in the poll that returns. What is left belongs to dropped calls.
- **One change waits at a time**, since every operation settles what is there before it
  asks for its own. `apply` is the only one to take its reply. The data of an upload has
  no entry, its checkpoint is that. An atomic upload keeps its own account, with the
  number of the call that began it.
- **What was not handed over in full was not done.** The session counts the bytes it
  gave the driver, and a request whose last byte never went is `NotSent`: no
  `Unconfirmed`, and no unknown publication. Passed over: a reading of the clock at
  admission alone, which races with the one in the step after it. A late operation does
  not get to admission either.
- **The end of a session is told once.** What came before it counts: the call has its
  answer, and the next one is told why there is no session. `Fault` carries whether an
  error holds the end, so nothing has to recognise it.
- **Dropped calls**: `take_dropped_changes` gives each with its number and its outcome,
  where `Unknown` comes again with the answer. `close` fails with `Unsettled` if one
  that nobody asked about was not made. An explicit close is entered before its future
  exists, so one that is never polled is made up for and told.
- **Exclusive creation**: as planned, a cell shared by the entry and the checkpoint. The
  checkpoint is bound to `exclusive` as well as to its path, and keeps every creation
  that is still open, since another session can tell of it later. An open creation gives
  no right to anything, a confirmed one does. The fields are private.
- `write_at` that fails halfway is `PartialWrite` with the confirmed bytes.
- The statuses 6 and 7, which only a client may make up, end the session: they do not
  say what became of the request.

A variant and not an accessor, because only those who know of the problem ask an
accessor. Nothing is repeated automatically.

**ERR-38, server events: one channel for all drivers.** As built in landing 8.
`with_events` on the Tokio server takes the same bounded `SyncSender<ListenerEvent>`.
`try_send` never blocks the runtime, and what is dropped is counted once, for whoever
holds the `ShutdownHandle` or the `AdmissionStats`. The driver owns the handle and drops
it at the end. Every standalone `serve_connection` takes one, the `EventSink`, for what it
has answered itself, and returns what ended the connection as a `ConnectionError` with
phase and cause (ERR-55). The types are at the crate root. Passed over: a callback,
which runs the application's code on the accept path.

Number, peer, listener and a weak handle are one private value of the `Request`
(`Whose`). It is not a field of `ContextInfo`, where one connection's handle could be
joined to another's number. Work on another thread takes a strong handle when it is
started, since a panic may come after the connection has gone. So a worker's outcome
that nobody asks for keeps the channel open, as an upgraded stream of the blocking
server does, and no request does.

**ERR-39, routes: `straumr_proxy::ConnectError`.** It holds the `Error`, the route it
belongs to if one was chosen (`RouteTaken`, `Direct` or `Proxy(ProxyAddress)`), and the
earlier ones with their errors. `ProxyAddress` is scheme, host and port. A `Proxy` still
holds credentials, whatever its `Debug` prints. The history travels with the opened
stream, where it can be asked for, so a failure of the origin's TLS or a verdict on a
forwarded request has it. Once the HTTP client has the stream, a failure of that is the
client's error and has none. `connect*`, `check`, `on_failure` and the HTTP adapter give
it; `Handshake` and `drive`, which know no route, keep `Error`. There is no conversion to
`Error`, since `?` would drop the history.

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

As built in landing 2. The contract is rule 8, in the rustdoc of `TlsStream`.

- **Failures have a direction and a provenance.** `TlsStream` has a latch for input and
  one for output, set once by type. A failed transport read ends reads only, a failure of
  TLS both. Decrypted data comes before a failed output. A transport's error is repeated
  by its code, or else is the source of a private payload, on the first report as on
  every other; `transport_error` reads it. `tls::Error::of` looks at the direct payload.
- **A constructor that fails is no stream.** It returns the transport's own error with
  its own kind. So `Heard` and the server's `accept` did not have to change.
- **Output that would block is kept.** The unsent rest, the flush for it and a
  close_notify asked for are owed, and one routine per driver pays them, whoever calls.
  The goodbye is taken only behind flushed output. A key update is taken like a write.
- **A blocking read pays before it waits** and says `WouldBlock` if it cannot. For two
  peers that are both full there are `output_owed` and `read_past_output`. Whoever reads
  while output is blocked stops at 64 KiB owed.
- **Both sides of a split asynchronous stream** leave a waker, and each wakes the other
  when that would get another answer now. An explicit flush of the transport is the
  writer's alone.
- `straumr_time::over` makes the error of a stream that a timeout ended, for straumr-ws
  and the server. The dialled stream and the server's upgraded one say `WouldBlock` for
  a write whose time is up.
- `straumr_ws::Error::Io` and `DialError::Io` hold an `Arc<io::Error>`, so a repeated
  report is the same error.
- The outbox hands out one failure by identity. What a session returns is traced to it
  when it returns, not when its stream reports, or the reason a session had before would
  be lost. An equal `Cancelled` counts as well.
- The ureq connector flushes while sending. A read timeout of ureq is a tick for TLS,
  since ureq goes on after waiting for a 100 in vain.

On Windows the system gives `TimedOut` for a socket timeout, and Microsoft calls the
socket indeterminate afterwards. A write that times out there ends the connection. For
reads the present warning stays: a blocking WebSocket that ticks by read timeouts
should use the stream of `dial`, whose deadline only abandons a poll.

### 1.5 The server and a bad body

As built in landing 8. `BodyError` is `Clone`, with its I/O error in an `Arc`. `collect`,
`json`, `form` and the multipart reader return it, and it is the payload of every error
that a plain read gives (`BodyError::of`), also when a failed upload or multipart reader
is asked again. The first failure stays true after the exchange has moved on. Three
variants are new. `Content(ContentError)` has the format, line and column for JSON, and no
text. `Unavailable` is a body that this side does not hand out, a 500 and no fault of the
client. `NoThread` is a 503.

`From<io::Error> for Reply` takes the status from that payload: 400 for content, 413
for limits, a multipart reader's included, the peer error's own for framing, 408 for
time. `NoWorker` stays a 503. Everything else is a 500, `InvalidData` included. A content
error says nothing about reuse: `drive` decides that by what was read.

A reply has two facts, `timed_out()` and `upload_failure()`. The status is settled on the
way out of each `Next::run`, by the upload of the request that this layer passed on, and
once more in `App::serve` by the original one after it is closed. The answer to a failed
upload remembers which upload that was: only for the same one is it kept as it is, with
what layers have added to it. A filter added since runs before the reply goes on. What
fails after all layers, a reply that cannot be sent or finds no worker, they do not see.
Every way to add a handler or layer takes `Into<Reply>`.

`FailureCause` has `Application`, for a handler's error, a reply that cannot be sent and a
reply's own source and its silence, `Content` and `Tls`. It is decided at the operation
and travels beside the error in `Failed`, which has no conversion from `io::Error`, so
that no `?` decides it. Only what a handler returns is looked at for a `BodyError`. The
sink of a push producer remembers its own failure, since the producer can replace or
swallow it. What an upgrade callback or an accept hook returns is `Application`, unless it
is directly a `Cancelled`, for the hook also the error of a TLS stream: that is the
application's declaration, and nothing the server could know. Passed over: going by kind,
which blames the client for a database.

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

**2. A stream that is over says so, and why.**
- Done, with ERR-68; see 1.4. Left to others: `Error::Timeout` of straumr-proxy has no
  source yet, and `drive` still forgets a flush (ERR-66), both 7. `Error::tls()` is 5.
- Landing 5 can use `transport_error`: an error of the proxy's TLS under the origin's is
  in there, and `of` answers for the origin alone.

**3. HTTP claims only what it knows.** Done, with these differences from the plan.
- `RedirectRefusal` has `InvalidLocation` and `Inadmissible` apart. A target that the
  URL parser takes and HTTP does not, such as `/%zz`, is refused at admission, before
  any dial.
- Evidence is one record per exchange under one lock (`Progress`), written before the
  forward hook or the header map runs. The calls and responses keep the records of
  the redirected requests, and a request whose exchange is over is still marked as sent
  when its last byte goes out.
- `h2::conn::ResetCause` holds the code, and a reset of ours is `Protocol` with it as the
  source. A GOAWAY that raises the last stream ends the connection, and our own server no
  longer sends one after a shutdown.
- `Rejection` and `Malformed` name their sources too.
- Beyond the plan: after a failed write the pump goes on reading what lies ready, so an
  early answer is not lost. A request whose upload that cut short is `Upload` with the
  failure as its source, which 5 has to keep when it splits the kind. An HTTP/1.1 head
  no longer goes out when a reader or a proxy's hook held the pump past the total, or
  when the final answer came before it.
- Nothing in straumr-ws had to change.
- Left to 5, as planned: `Limit(kind)`, `Local`, `TlsSetup`, typed `Invalid`, the split of
  `Upload`. A poisoned pool or pipe is still `Transport`.

**4. A refused certificate says why, and which one.** Done, with STR-502, as 1.3 now has
it. For the landings after it:
- `straumr_http::tls::certificate_rejection` still gives the alert alone. The reason is in
  `tls::Error::of(..)`, and 5 hands it on.
- `RootsError` names the setting whose source cannot be read, and never a path. `NativeRoots` and `Skipped` are
  a report the caller asked for and have it.
- The errors of `x509` and `rsa` name their sources too, and say nothing twice.
- `straumr-server` needed no edit. Its private `IdentityInput` is 8.
- Left: STR-610.

**5. HTTP keeps the cause and names the limit.** Done. Where 1.3 says otherwise, this
holds. Also done here: ERR-19, ERR-25, and `Invalid` for `https` over `Tcp`.
- `Target::origin_session` builds the TLS session before the dial, `OriginSession::open`
  runs it. A policy that fails is `TlsSetup`, without provenance.
- `tls()` gives owner and error. `OriginCertificate` has no alert, and
  `certificate_rejection` is gone. `Error::from_tls`, `from_stream` and `with_tls` record
  it; `Transport::tls_peer` declares the owner. A proxy's TLS under the origin's is not
  attributed.
- `Truncated` goes by `UnexpectedEof` on a read, whichever stream says it.
- Requests waiting on a connection that nothing has begun on are told its TLS failure
  itself; on any other they get `ConnectionClosed` with the failure as source. The first
  reason that ended admission is the one that counts.
- After a failed write the first failure counts, except behind an alert that is read when
  the write had no TLS error.
- The driver has the rule for `Expect` for both engines: a final answer before anything
  of the body went stops the upload. straumr-http-core did not change.
- `LocalKind` also has `Task`. It has no socket or lookup yet: `DialError` on the direct
  path and the proxy's `LocalSocket` bring them in 6.
- `Invalid` is what the caller gave, also in `resume`; `Resume` is the server's answer.
- A range not above the limits is judged first; equal limits are wire, decoded, buffered.
- `LoginProvider` returns `LoginError`. The error of anything but this login becomes
  `Error::LoginProvider`.
- `Error::with_plain_source` vouches for a source's `Debug`; `SafeDebug` is the rule for
  an `io::Error`, for 8 too. A response as a reader is never `TimedOut`.
- Left: ERR-130 (straumr-tls), and ERR-110, whose text `Debug` can still pass on.

**6. Dialling: whose failure, and before or after.** Done, with STR-530. What differs from
the plan, or was not in it:
- The proxy has one variant for a failed dial, `Error::Dial { target, source: DialError }`,
  in place of `OriginDial`, `ProxyDial`, `ProxyNoRoute` and `LocalSocket`, and so no
  `OriginNoRoute`. The target is not the route: a SOCKS proxy can leave the lookup of the
  origin to this host. Passed over: a variant per fault, which loses the target of a
  local failure and lets a new class of `DialError` pass for the peer's.
- `Error::from_dial` makes the HTTP error, `ErrorKind::of_dial` its kind: `Local(Socket)`,
  `ConnectTimeout` for `Expired`, else `Connect`. An `io::Error` made from a `DialError`
  keeps it as its payload, and `DialError::lookup` gets it back.
- A `Resolver` gives a `DialError`. `Expired` from one is `Silent`, since it does not know
  our deadline. An empty list is a failed lookup.
- `AddrInUse` from `connect` over TCP: another socket at once, three in all while there is
  time, then `Local`. `AddrNotAvailable` stays `NoRoute`, although Linux says it of
  exhausted ports as well: it is also what a host without IPv6 says of `::1`, and a dead
  proxy on `localhost` has to be marked down there. Passed over: `NoRoute` for both, which
  a refusal by another address outweighs, and which lets PAC pass over a candidate.
- **Whoever ends an attempt says whose limit it was.** A clock cannot tell afterwards: a
  proxy route's share of the caller's time ends before the caller's deadline. A connect
  timeout is one of three. One of the connector's own limit (`Error::of_own_limit`, which
  the adapter sets from `Budget`) is shared with the requests that wait for the dial. One
  of a deadline that was given remembers which, and one that says nothing is unknown.
  After these two the others dial themselves, in their own time. A total timeout is never
  shared, whoever's it is, and every other failure is.
- A total timeout that replaces a failure has that as its source. Only a connect timeout
  whose deadline was the very end of the total becomes the total timeout itself. The
  failure is shared first, as it was.
- The stage is also kept in `Hop`, for a total timeout that ends the acquisition from
  outside. While a built-in connector runs that is `Connector`, not closer.
- `TlsPolicy::client` gives a `TlsSession`, which only offers what was asked for, or fails
  with `UnofferedProtocol` before the dial. `TlsPolicy::handshake` is gone, and with it
  the check behind the handshake: the TLS client refuses what it did not offer.
- `Unix` has a connect of its own, by the rules of the TCP one, and a path that cannot
  be the address of a socket is `Invalid`.
- Left: STR-680.

**7. The same event has the same name through a proxy.** Done, as 1.3 now has it, with
STR-670 and STR-680. What differs from the plan, or was not in it:
- `SocksReply` is `V4` or `V5` with an enum for each, one type for straumr-http and
  straumr-proxy. The diagnostics event has the version too.
- The owed flush is a step of the handshake, `Step::Flush`, and so is work of the login
  provider, `Step::Login`. So the connector looks at the time and at a refusal by others
  before each call into a provider, and names it as the step that took the time.
- `drive` gives `Error::NotReady` where the stream was not ready. Passed over: a third
  `Progress`, which `drive(..)?` would drop, and then a request goes out into a
  handshake that is not over. Every other error ends the handshake. The outer kind counts.
- `AuthenticationRejected { remembered }` says that the decision came from memory, not
  that nothing was sent: an attempt under way can have sent some. The HTTP client gives
  one failure to all who waited, so `on_failure` is where to count.
- **A refusal was lost at the last permitted request and at the last permitted byte**, and
  the password sent again later. What a 407 says is now judged at its head, before any
  budget. A Digest challenge is kept from there too, or Basic would go out once more.
- An `Exchange` says what it has proved so far (`Proof`). A 407 after all of it is a
  refusal, whatever token it has, and no answer to the first message of NTLM says anything
  about a password, since that message is the same for everybody.
- A login as somebody else takes no turn of the password's, unless the proxy then wants the
  password.
- After the time is up the TLS handshake with a proxy sends nothing more either.
- **A provider that fails here is not remembered, with one exception.** `LoginError::Denied`,
  which `Sspi` gives for `SEC_E_LOGON_DENIED`, is `Error::LoginDenied`, and is remembered if
  the login was made with the proxy's credentials: whoever denied it may count towards a
  lockout. `LoginProvider::uses_credentials` says so. A verdict on somebody else's login,
  good or bad, is no longer kept for the configured password.
- **A 407, or a success, that came before the request was out was held for or against the
  password in it.** `ForwardProxy::response` is told what of the head had gone when the
  response began. It counts only if that was all.
- The option for a 407 as the response is `HttpConnector::refusals_as_responses`.
  `on_failure` still hears it.
- `check` orders the routes as a connection does, so that both look at the same proxy.
- `straumr_ws::DialError` goes by kind alone. The TLS of a proxy stays with `Connector`, or
  "the server is not trusted" would be said of the proxy.
- STR-680: a socket connected to itself is tried again with another one, as a taken port
  is, and is `Local` when the tries run out. Passed over: calling it refused at once. Two
  equal addresses do not prove that nobody listens where the kernel rewrites addresses.
- straumr-http alone did not compile on Unix since landing 6: it used a conversion of
  socket2 that a test dependency of another crate turned on.

**8. The server says whose body and whose failure.** Done, as 1.3 and 1.5 now have it,
with `WalkError` in ERR-13 and with STR-620, which halves the writes of a small buffered
reply. For the landings after it:
- `Failed` and `Kept` in straumr-server's `failure.rs` are the cause beside the error, and
  one error for two sides. `Shown` there is the `Debug` of a foreign one.
- The compile-time checks for this crate are in its `lib.rs`.

**9. SFTP says what is known.** Done, with ERR-37 as 1.3 now has it. Other differences
from the plan:
- A request before the version is `NotReady`, a variant of its own, and not `Misuse`.
- `TimedOut` has the limit and a `Failure` for all three limits, not only connecting.
- `IoCause` holds an `io::Error` in an `Arc`, so `Error` is `Clone`. Its `Debug` follows
  the rule for foreign sources. A failed pipe keeps its error too.
- `ForeignText` holds what a server or `ssh` said and escapes it when printed, characters
  that turn the direction of text included.
- Beyond the plan: data that has arrived is delivered, and writes that are answered are
  counted, though the session ends in the same read. A download that cannot be checked
  says so and keeps its checkpoint. A session whose writer failed, or whose reader has
  ended, does not wait for what cannot come.
- Left: STR-590.

**10. The rest, and the durable text.** Mechanical.
- Closes ERR-41 and ERR-40 for whatever no landing touched. In straumr-http,
  straumr-proxy and straumr-ws nothing is left of either, but for the public enums that are
  no errors and are exhaustive: `Route`, `ProxySlot`, `PacSource`, `PacFailure` and
  `TargetScheme` in the proxy, `Endpoint`, `Scheme`, `Role`, `Received` and
  `OpeningResponse` in ws. `Step` and `Progress` are closed on purpose.
- In the test that sends the same causes through every adapter, the pairs that landing 7
  has are in straumr-proxy's `tests/http.rs` and straumr-ws's `tests/dial.rs`.
- Adds the compile-time checks, one test in straumr-family-tests that sends the same
  causes through every adapter and pins kind, evidence, cause and text, and
  `reference/error-model.md` with sections 1.1 and 1.2. Then `notes/errors.md` and this
  file go.
- Needs all others, the independent fixes included.

**Independent fixes**, all done: ERR-26 (ask the
logger for each level that `emit` uses), ERR-45 (a type for stored heads beside the one
for calls out of order). ERR-68 is done with 2. ERR-67 is done: `Debug` in straumr-http-core shows
names and lengths, and no value, target, reason phrase, payload or buffer.

## 3. Refused, with the evidence

- **ERR-60 as a fault.** `Connection::client` checks `ServerAuth::requires_name` before
  any verifier runs, so the branch is not reached. Landing 4 made it a configuration
  error and left the reason there.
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
| 1 | done | 22 | done | 43 | done |
| 2 | done | 23 | done | 44 | done |
| 3 | done | 24 | done | 45 | done |
| 4 | done | 25 | done | 46 | done |
| 5 | done | 26 | done | 47 | done |
| 6 | done | 30 | done | 48 | done, in part refused |
| 7 | done | 31 | done | 49 | done |
| 8 | done | 32 | done | 50 | done |
| 9 | done | 33 | done | 51 | done |
| 10 | done | 34 | done | 52 | done |
| 11 | done | 35 | done | 53 | done |
| 12 | done | 36 | done | 54 | done |
| 13 | done | 37 | done | 55 | done |
| 14 | done | 38 | done | 56 | done |
| 15 | done | 39 | done | 57 | done |
| 16 | done | 40 | 10 | 58 | done |
| 17 | done | 41 | 10 | 59 | done |
| 18 | done | 42 | done | 60 | refused, done |
| 19 | done | 63 | done | 61 | done |
| 20 | done | 64 | done | 62 | done |
| 21 | done | 65 | done | 66 | done |
| 67 | done | 68 | done | | |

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
type it matches. Landing 7 was the last that it has to wait for, so one change now takes
all of them. By reading, it does not
compile against this tree today: see `ChainOnly` below.

- `crates/net/src/wire.rs`
  - `send_error`: `Unsent` is `error.unprocessed()`, everything else `InFlight`. Keep
    the guard on every conversion that drops the transmission state, as those to
    `InvalidRequest` and `ProxyAuthentication` do. `ProxyCertificate` joins the TLS
    kinds. `PoolFull` and `ConnectionClosed` stay retryable, and `TlsSetup` is not
    invalid input, since loading roots can fail for a moment. `Local` for a broken
    invariant is not retried. `body_error` stays `Acknowledged`.
  - The kinds that it matches: `Refused`, `Redirect` and `Upload` are gone. `Upload` is
    `RequestBody` for a reader that failed or had another length, and `UploadCutShort` for
    an answer that came first. `Limit` has a `LimitKind`: `UrlBytes`, `RequestFields`,
    `RequestFieldBytes` and `HeaderMap` before anything was sent are the invalid ones.
    `OriginCertificate` has no payload. `Local(LocalKind)` is new, `Socket` in it for a
    host out of descriptors. `Truncated` comes over TLS too, which was `Transport`.
  - `dispatch()` is an `Option`. `connect_stage()` can be set on a `TotalTimeout`, and after a
    redirect it does not mean that nothing was sent. `ConnectStage::Tcp` is `Dial`, and
    `Pool` is new.
  - A connector that ends an attempt by a limit of its own says so with
    `Error::of_own_limit`, and one that runs TLS sets `Transport::tls_peer`. The one in this
    file only passes `target` on.
  - `timeout` goes, for `is_timeout()`. `tls_message` goes, for `tls()`, with the EMS
    case kept through `redact`.
  - `Forward` goes, for `HttpConnector::refusals_as_responses`, and
    `forward_refusal_keeps_the_response_head` tests that option and the verdict. CONNECT
    stays separate. `RejectingProxy` in the tests implements `ForwardProxy`, whose
    `response` has a third parameter, the `Dispatch` of the request's head.
  - The source of an error of the connector is a `straumr_proxy::ConnectError`, and the
    `straumr_proxy::Error` is its `error()`. The test that wraps an
    `Error::OriginTls` has to follow. `Socks` holds a version.
    `connect_stage()` can now be `Resolve`, `Dial` or `Tls` through a proxy too, where it
    was always `Connector`.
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
  `straumr_proxy::Error`. Its loop over `Step` has two more: `Flush`, answered with
  `flushed()` after the stream was flushed and before anything is read, and `Login`,
  answered with `log_in()`. Tests that feed a reply by hand need both. `Error::NotReady`
  comes from `drive` alone, which bifrost does not use. `AuthenticationRejected` has the
  field `remembered`, always false from a handshake, and `LoginDenied` stands beside it
  for a login provider's own refusal. `Timeout` has fields. `OriginTlsSetup` and
  `LoginProvider` are new there, and `Dial` stands for `OriginDial`, `ProxyDial`,
  `ProxyNoRoute` and `LocalSocket`. A login provider returns `LoginError`, and a settings
  program is a `SettingsHelper`. `Dial` has a `step`. A provider or exchange of bifrost's
  own would need `uses_credentials` and `proof`; it has none.
- `crates/net/src/test_support.rs`: a foreign `io::Error` becomes `Io`, no longer
  `Transport`.
- TLS policies: `TlsPolicy::client` returns a `TlsSession`, with `open` for the handshake,
  and `TlsPolicy::handshake` is gone. A factory given to `TlsPolicy::custom` must not offer
  more ALPN protocols than it is asked to. `tls::certificate_rejection` is gone, for
  `tls()`. `Target::origin_session` and `OriginSession::open` stand for `Target::origin`.
- `crates/jmap`: its tests build `straumr_ws::Error::Io` from an `io::Error`, which is in an
  `Arc` now. bifrost does not use `straumr_ws::DialError`, which has `TlsSetup`, an HTTP
  error in `Io`, `tls()`, `tls_peer()`, and a timeout with stage and source.
  `sync/error.rs` matches the WebSocket errors with wildcards. What a
  lost completion means in `client_ws.rs` does not change.
