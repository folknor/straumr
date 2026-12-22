# Findings from the error model review

Two readers reviewed the error model of the whole workspace independently, at
`41aa0df` and `1c01bab`. Everything here comes from reading unless an entry says
otherwise; nothing was run. "Both" means that both readers found it.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, or verified incorrect, owes comments at the code
   sites it names before it is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents.

Paths are relative to the crate's `src/` unless they name the crate.

---

## Faults

Behaviour, or a promise in the documentation, that is wrong whatever shape the
error types get.

### straumr-sftp

**ERR-2 - Misleading `io` kinds, and a lost explanation.** As an `io::Error`,
`HostKey` and every `Connect` failure become `ConnectionRefused`, the kind that
invites a retry. A connect timeout drops what `ssh` had said, since `Client::fail`
collects it for `Closed` only.

**ERR-3 - A local mistake is called the server's.** `Session::request` uses
`Protocol`, documented as a violation by the server, for a request made before the
server's version arrived. `driver/blocking.rs::run` uses it for an internal
invariant.

**ERR-4 - A failed sink or source loses its own error.** `Client::local` builds a
new `io::Error` from the kind and text of the old one, so the system's code or a
typed cause is gone.

### straumr-tls

**ERR-5 - On macOS a verifier that could not run blames the certificate.** With no
time from the configured clock, `system/macos.rs::Verifier::verify` returns
`BadCertificate`, which counts as a certificate error all the way up. The built-in
path says `NoVerificationTime` and Windows `InternalError`. The same constant covers
failing to create the policy or set its date. All of them refuse the connection.
Also: a custom verifier that returns `Unknown(80)` passes the test that excludes
`InternalError`, though it is the same alert.

**ERR-6 - A blocking stream that is dead for good reports a timeout for ever.** A
failed write ends `TlsStream` (`send_queued` in `stream.rs`), and every later call
repeats the first error with its kind. After a socket write timeout that is
`WouldBlock` or `TimedOut`, which `straumr_ws::Error::is_timeout` takes for an intact
connection, so a caller that flushes again as documented loops for ever. A
`BlockingTunnel` through an https proxy has the same stream. straumr-server solved
it for itself in `for_application` in `time.rs`.

**ERR-7 - Errors that hold an error do not name it as their source.**
`tls::Error::{Config, Entropy, StapledCrlInvalid}`, `ConfigError::StapledCrl`,
`x509::Error` and `rsa::Error`. In straumr-http-core `ConnError` and
`SendError::Field` have the same gap. Both.

**ERR-8 - Loading roots hides what went wrong.** `NativeRoots::into_result` turns
every error of an explicit source into `NotFound`, a permission failure included.
`native::add_file` can put a label from the file in `Skipped.reason`.

### straumr-server

**ERR-9 - A client's malformed JSON, form or multipart is answered with a 500.**
`Body::json` and `Body::form` in `web/body.rs` wrap the parse error in
`io::Error::other`, `web/multipart.rs` returns `InvalidData` for bad syntax and for
limits, and `From<io::Error> for Reply` makes a 500 of all of them. The README
promises the right 4xx when the body was at fault. An application's own
`io::Error`, `InvalidData` included, has to stay a 500, and a parser's text can quote
the body. Both.

**ERR-10 - A timeout and a limit reach a handler as text.** `BodyError::error` in
`exchange.rs` keeps the type for `Malformed` only, and a limit has the same kind as
bad framing, so a handler cannot make its own 413.

**ERR-11 - The application's failing body is blamed on the connection.** An error
from a streamed reply's own reader leaves `answer` in `web/drive.rs` and is
classified as `Transport` or `Timeout`, as if the client had gone. A TLS handshake
that this side refused is `Transport` too. That `classify` goes by kind was ruled for
the decision about a 408; marking the source does not touch it. Both.

**ERR-12 - A late request timeout may be recorded as an upload failure.** If a
handler has seen a failed upload and then runs into `request_timeout`, `Next::run`
and `App::serve` may overwrite `RequestTimeout` with `Upload`. From the order of the
assignments; the scheduling was not worked out.

**ERR-13 - Small ones.** `WalkError` in `web/forwarded.rs` has neither `Display` nor
`Error`. README examples answer `Err(_)` with a 400, which is wrong for an exceeded
limit. The README's asynchronous example needs an explicit conversion to `Reply`.

### straumr-http and straumr-http-core

**ERR-14 - A standalone error claims that nothing was sent.** `Error::new` in
`error.rs` starts with `Dispatch::NotSent`, and `From<io::Error>` builds on it. In the
README's first example a failing stdout gives `NotSent` for a request that was sent
and answered. The parsers in `resume.rs` do the same for a bad acknowledgement of an
upload. A caller that retries on `NotSent` repeats a POST. Move: no answer until the
client has set one (see the decision ERR-30). Both.

**ERR-15 - A cut-off answer is `Truncated` over HTTP and `Transport` over HTTPS.**
`pump` in `session.rs` makes every read error `Transport`, the TLS stream's missing
`close_notify` included. A caller that resumes on `Truncated` works in tests and not
in production.

**ERR-16 - Causes are dropped.** A failing request body (`poll_upload` in
`session.rs`, `follow` in `client.rs`) becomes a bare `Upload`, so a broken disk
cannot be told from a server that answered early. The same for JSON, text and
decoder errors, for `Invalid` from `client/policy.rs`, for `header_error` and for
`resume.rs`. Text that can quote a body has to stay out. Both.

**ERR-18 - `DialError::source` skips the error it holds.** In `socket/connect.rs` it
returns the source of its `io::Error`, usually nothing. On the direct path
`transport.rs` then loses whether the failure was `Local`, `NoRoute` or
`Unreachable`, so a process out of file descriptors reports an unreachable server.
Both.

**ERR-19 - An unusable TLS setting is found after the dial and blamed on the
origin.** Roots that do not load read `OriginTls` on the direct path. The proxy checks
its own before dialing. Both.

**ERR-20 - Small ones.** `Response` as a reader gives every error the kind `Other`.
The `Tcp` connector gives `Connect` without a source for an https URL, a wrong
setting. The `Unix` connector sets no stage. The code of a GOAWAY is thrown away. The
rustdoc of `Event::Rejected` and `Rejection::HeadersTooLarge` describes the server's
side only, and the advice on `ConnError` blames the peer for a local close. Most
variants of `ErrorKind` have no documentation.

### straumr-proxy

**ERR-21 - A SOCKS reply forgets its version.** `Socks4::receive` and
`Socks5::receive` in `handshake/socks.rs` return the same `Error::Socks(code)`, and
`via_proxy` tries the next address for codes 3 to 6. A version 4 reply with one of
those bytes causes another attempt, and a version 5 reply of 91 gets a version 4
meaning in straumr-http's `SocksReply`.

**ERR-22 - `drive` calls "not ready" a timeout.** `handshake_io_error` in `drive.rs`
turns `WouldBlock` and `TimedOut` into a `Timeout` without a source, and a write of
zero bytes is taken for the peer's end of input.

**ERR-23 - Missing local connectivity is blamed on the proxy.** `route_failure` in
`connector.rs` reports `ProxyNoRoute` as `ProxyUnreachable`, and `origin_dial` in
`error.rs` merges `NoRoute` into `OriginDial`.

### straumr-ws

**ERR-24 - A failed write loses its typed cause.** `again` in `error.rs` rebuilds an
error from text, so a TLS cause seen on a read is gone on a write. Both.

**ERR-25 - An untrusted server has another name behind a proxy.**
`From<HttpError> for DialError` in `dial.rs` looks at the stage before the kind, so
the same refusal is `Certificate` directly and `Connector` through a proxy.
`test_untrusted_certificates_are_refused` pins the difference without a reason.
Both.

### straumr-diagnostics

**ERR-26 - `enabled()` can say no although an event would be logged.** It asks the
logger about `Debug` only, while `emit` also logs at `Warn` and `Error`.

### Left out of the merge

Smaller points of the two reports that had no entry, and eight found while the
design was made (ERR-59 to ERR-66), and what the landings came across.

**ERR-42 - `ErrorKind::Redirect` merges three events and loses the response.** Too
many redirects, a redirect from HTTPS to HTTP and an unusable `Location`
(`RedirectPolicy::next` in straumr-http's `client/policy.rs`) are one error without a
source. A refused cross-origin redirect does better: it returns the response with a
`RedirectRefusal`.

**ERR-43 - A client certificate refused over TLS 1.3 is a transport error.** The
server's alert comes after this side's handshake is done, so straumr-http gives
`Transport` on the first read, and `OriginTls` for the same refusal over TLS 1.2.

**ERR-44 - An ALPN answer that was not offered is a string.** `TlsPolicy::handshake`
in straumr-http's `tls.rs` puts "unexpected ALPN" in an `io::Error`. The session it is
given then offered more than the caller says, through a factory or a session built
apart, so it is a wrong setting and not the origin's fault.

**ERR-45 - `InvalidState` in straumr-http-core is two types in one.** It mixes calls
out of order with the rules that a stored head breaks in `raw.rs`.

**ERR-46 - `Protocol` of straumr-sftp holds only text.** A caller cannot tell which
rule the server broke.

**ERR-47 - Foreign sources appear in `Debug`.** The error types of straumr-http,
straumr-proxy and straumr-ws and the server's `ListenerEvent` derive `Debug`, so the
error of a custom TLS factory, resolver or connector is printed with whatever it
quotes. straumr-proxy says so in its rustdoc, the others do not.

**ERR-48 - SFTP messages hold paths and text from the other side.** The end of what
`ssh` wrote, status texts and remote and local paths are in `Display`. `Failure.message`
keeps its line breaks, so a server can write lines of its own into a log.

**ERR-49 - Errors about imported certificates are private types.** `ExtraRootError` in
straumr-tls's `system/mod.rs` and `IdentityInput` in straumr-server's `tls.rs` know the
index or the field, and nobody outside can read them.

**ERR-50 - A remembered login refusal looks like a new one.** straumr-proxy returns
`AuthenticationRejected` both when the proxy has just refused and when
`logins.rs::admit` refuses without sending anything. Whoever counts attempts before a
lockout cannot count.

**ERR-51 - `Dispatch::NotSent` can be read as "nothing went out".** Through a proxy a
CONNECT, a TLS handshake or a login may have been sent. The rustdoc does not say so.

**ERR-52 - The head of a forward proxy's 407 cannot be had.** straumr-proxy turns it
into an error. bifrost needs the response for its ledger and wraps `ForwardProxy` to
swallow the verdict.

**ERR-53 - A bad stapled OCSP response and a wrong raw key say no more than that.**
`check_stapled_ocsp_for_issuer` in straumr-tls folds stale, unreadable, unauthorised and
unknown into `OcspResponseInvalid`. `check_raw_key` gives `BadCertificate` for a key
that is not pinned.

**ERR-54 - Middleware sees a 500 where the client gets a 413.** The status of a failed
upload replaces the handler's only in `App::serve`, after every layer has run.

**ERR-55 - A standalone server connection keeps handled failures to itself.**
`web::serve_connection` and its Tokio twin return the error that ended the connection.
One that was answered goes to the process-wide diagnostics as an `io::ErrorKind`.

**ERR-56 - A replayed stream error loses its cause.** `again` in straumr-server's
`web/outbox.rs` keeps the kind, and `Failure::Transport` in straumr-tls's `stream.rs`
the kind and the text. The system's code and a typed cause are gone. Also when the
first call to report a failed write is already a later one.

**ERR-57 - A WebSocket dial timeout drops the connector's error.**
`From<HttpError> for DialError` in straumr-ws keeps the stage only.

**ERR-58 - A ranged response that is too short and one that is too long are both
`Resume`.** `Reading::poll` in straumr-http's `client.rs`.

**ERR-60 - A branch that cannot be reached would blame the certificate.** Not a fault
that can be seen. `Platform::check` in straumr-tls's `tls/connection/translate.rs`
answers `CertificateRejected(BadCertificate)` for a missing server name, but
`Connection::client` has refused such a configuration before. What is left: make the
branch a configuration error, and say there why it is not reached.

**ERR-61 - A leaf of our own that is refused reads as the peer's.** The checks of a key
against its leaf in `tls/config.rs` give `BadCertificate` for an empty chain and an
unreadable leaf handed to `try_identity`, and `is_certificate_error` says that the
peer's was not accepted.

**ERR-62 - Two alerts of straumr-tls are not the ones the specifications ask for.** A
`CertificateVerify` whose signature is wrong gives `bad_certificate` in TLS 1.3
(`verify_signature` in `tls/crypto/sign.rs`) and has to give `decrypt_error` (RFC 8446
section 4.4.3). A TLS 1.2 server that misses a client certificate sends the alert
`certificate_required`, which only TLS 1.3 has, in place of `handshake_failure` (RFC
5246 section 7.4.6; `tls/conn/server12.rs`). The connection is refused in both.

**ERR-63 - A Windows login that fails here counts as refused by the proxy.**
`Client::step` in straumr-proxy's `auth/sspi.rs` turns every unexpected status of the
security provider into `AuthenticationRejected`, also in the first step, before any
credential was sent. The verdict is remembered, so later connections are refused too.

**ERR-64 - The ureq connector reports a record as sent that may not be.**
`transmit_output` in straumr-tls's `connector.rs` returns after `write_all`, and
`TlsStream::write` keeps a failure of the last record for the next call. That is then the
read, under another timeout.

**ERR-65 - A good answer can fail as `Upload` after the wait for 100 is over.** The
session in straumr-http clears `Exchange::waiting` when the continue timeout ends, while
the core still waits for the first write of the body. If the reader is not ready until a
final response has come, `ClientConn` in straumr-http-core has refused the upload by
then, `Exchange::head` has not stopped it, and the next `send` ends an exchange whose
answer is still arriving.

**ERR-66 - A blocking proxy handshake forgets a flush.** `drive` in straumr-proxy's
`drive.rs` starts every call with `flushed = true`. If a flush gives `WouldBlock` and the
caller calls again, it goes straight to reading, and the proxy may still wait for the
request.

**ERR-67 - straumr-http-core prints URLs in the `Debug` of a head.** `FieldValue` in
`redact.rs` hides only fields with the name of a credential, so a signed address in
`Location` or `Referer` is printed, path and query. `Target` hides the query of a
request target and not its path. Ordinary values are shown on purpose, and
`tests/redaction.rs` pins it. The predicate for credential names also decides what
HPACK indexes, so it is not the place for a change. From reading.

**ERR-68 - `WsUrl` prints its query.** The type in straumr-ws's `url.rs` derives
`Debug`, target included, where `ServerHandshake` leaves the query out because it can
carry a token. From reading.

---

## Decisions

Changes to the model itself. They break public types, which is free only before the
first release. Each carries the readers' proposal. **Not to be worked before the
user has ruled on them.**

**ERR-30 - `dispatch()` answers only when it knows.** `Option<Dispatch>`, `None` for an
error that belongs to no request. Closes ERR-14. Both.

**ERR-31 - A refused certificate says why, and which one.** 18 of the 24 reasons the
verifier knows become `BadCertificate`, and HTTP keeps only the alert. Proposal: one
variant with a public, non-exhaustive reason and an optional position in the chain,
used by the built-in and the platform verifiers. The alert stays available. Both. One
reader warns that a chain can have several faults, so the position is evidence and
not a verdict.

**ERR-32 - One way to the TLS cause.** An `io::Error` hides its payload from
`source()`, so bifrost wrote the same workaround twice. Proposal: a typed accessor on
the HTTP, proxy and WebSocket errors that works through any connector. One reader
would also store the payload itself as the source. Both.

**ERR-33 - HTTP kinds that merge different events.** `Limit` names no setting, and
head limits read `Protocol`; `NotSent` is a kind for a full pool and for a connection
that closed; `Upload` covers a failing body and an early answer; `Reset` does not say
which end reset. Proposal: name the limit, and split the others. Both.

**ERR-34 - A redirect and the real kind.** After a redirect, a later failure becomes
`RedirectAfterDispatch` with the real error as its source. One reader wants the real
kind back, with the warning in `dispatch()` and `redirected()`. The other wants the
present protection kept.

**ERR-35 - Help with retrying.** One reader wants a verdict (not sent, refused
unprocessed, unknown), `is_timeout()` and whether the connection was reused. The other
wants a predicate for "this request was not processed" and leaves the policy to the
caller.

**ERR-36 - A timeout says which budget and which step.** The proxy's `Timeout` covers
lookup, dial, login, CONNECT and TLS; the server's body timeout covers the total and
the progress window; the pool wait has no stage. Both.

**ERR-37 - SFTP says when the outcome is unknown.** A connection that ends after a
`remove`, `rename` or `mkdir` was sent gives the same error as a harmless read. Only
the atomic upload has `CommitUnknown`.

**ERR-38 - The Tokio server gets the event channel of the threaded ones.** It reports
failures only to the process-wide diagnostics, with an `io::ErrorKind`. Both.

**ERR-39 - Proxy errors name the route.** Only the last route's failure is returned,
and no error says which proxy it was.

**ERR-40 - One rule for messages.** Some errors print their source and also return it,
so a chain is printed twice, and HTTP prints "HTTP Connect". Proposal: a full sentence
about this layer, the cause only in `source()`, as straumr-proxy does.

**ERR-41 - `#[non_exhaustive]` where a set will grow.** Among them `ErrorKind`,
`ConnectStage`, `SocksReply`, `RedirectRefusal`, `FailureCause`, `BodyError`,
`RequestFailure`, `ListenerEvent`, and several in straumr-sftp and straumr-ws.
`Dispatch` can stay closed. Both. A compile-time check that every public error is
`Send` and `Sync` belongs to the same change.
