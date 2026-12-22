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
`ConnectStage` gains `Pool`, and `Tcp` becomes `Dial`, for Unix sockets too. The proxy
has `Timeout { step, limit, shared_out }`: steps lookup, proxy dial, proxy TLS, login,
handshake, origin dial, origin TLS; the limit is the connector's or the caller's; the
flag says that a route's share of it ended the step. `judge`, `fallback` and
`marks_down` keep deciding by their own state. The server has
`BodyError::Timeout(UploadLimit)`, total or progress, recorded where the minimum is
taken, the total first if they are equal. The WebSocket dialler keeps the connector's
error behind its timeout.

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
- Closes ERR-41 for whatever no landing touched, the rest of ERR-20 and of ERR-40.
- Adds the compile-time checks, one test in straumr-family-tests that sends the same
  causes through every adapter and pins kind, evidence, cause and text, and
  `reference/error-model.md` with sections 1.1 and 1.2. Then `notes/errors.md` and this
  file go.
- Needs all others, the independent fixes included.

**Independent fixes**, each mechanical, for whoever is in the crate: ERR-26 (ask the
logger for each level that `emit` uses), ERR-45 (a type for stored heads beside the one
for calls out of order), `WalkError` in ERR-13. ERR-68 is done with 2. ERR-67 is done: `Debug` in straumr-http-core shows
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
| 1 | done | 22 | 7 | 43 | 5 |
| 2 | done | 23 | 6 | 44 | 6 |
| 3 | done | 24 | done | 45 | independent |
| 4 | done | 25 | 7 | 46 | done |
| 5 | done | 26 | independent | 47 | 5, 8 |
| 6 | done | 30 | done | 48 | done, in part refused |
| 7 | done | 31 | done | 49 | 8 |
| 8 | done | 32 | 5 | 50 | 7 |
| 9 | 8 | 33 | 5 | 51 | done |
| 10 | 8 | 34 | done | 52 | 7 |
| 11 | 8 | 35 | done | 53 | done |
| 12 | 8 | 36 | 6, 7, 8 | 54 | 8 |
| 13 | 8, independent | 37 | done | 55 | 8 |
| 14 | done | 38 | 8 | 56 | done |
| 15 | 5 | 39 | 7 | 57 | 7 |
| 16 | 5 | 40 | 5, 7, 10 | 58 | 5 |
| 17 | done | 41 | each, 10 | 59 | done |
| 18 | 6 | 42 | done | 60 | refused, done |
| 19 | 6 | 63 | 7 | 61 | done |
| 20 | 5, 6, 10 | 64 | done | 62 | done |
| 21 | 7 | 65 | 5 | 66 | 7 |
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
