# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong.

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

Paths are relative to the crate's `src/` unless they name the crate.

---

## TLS

## STR-904 - A sound certificate is called malformed for a policy qualifier that is not known

`parse_certificate_policies` in `straumr-tls/src/x509/cert/parse.rs` gives `Error::Malformed` if the `certificatePolicies`
extension is critical and has a qualifier other than the two of RFC 5280, a practice statement and a notice.
Refusing is right: section 4.2.1.4 asks it of whoever cannot interpret a critical extension with its qualifiers. But the
certificate can be sound, and whoever looks into the refused peer is sent after a fault that is not there. The error is also given at
once, so it hides a real fault later in the extension. For names of unknown forms in a critical
`subjectAltName` there is `Error::UnsupportedName`, which comes only once the rest of that extension is found in order
(`walk_general_names`). It takes an authority that marks the policies critical and uses a qualifier of its own. Move: the
same order here, with an error that says that this crate reads no further. No variant of `x509::Error` fits:
`UnsupportedName` is about names and `LimitExceeded` about counts. Another shape to weigh, not argued out: the parser
only notes such a qualifier, and `CaRole::check_critical_extensions` refuses the certificate with
`UnsupportedCritical`, as it does for any critical extension that is not known. That needs no new error and hides no
fault elsewhere in the certificate, but `Certificate::parse_der` would then accept it, so every reader of
decoded certificates has to be gone through first. From reading, not run.

## HTTP

## STR-911 - The pooled HTTP client does not tell the HTTP/2 engine how many requests it opens

`H2Engine::new` in `straumr-http/src/session/http2.rs` leaves `max_concurrent_streams` of the engine's `Config` at 100,
while `limits.h2_streams` can be set higher. A client sends no such setting, but the default bursts of the control and
reset budgets, the default of `max_unread_answers` and the number of given-up streams that the engine remembers follow
it, and its documentation asks a client to set it to the requests it will have open if they are more than 100. It takes
`h2_streams` well over 100 and a server that allows as many. Then more than 1000 control frames with no request and no
body data between them end the connection with `ControlFlood`, and once more than 256 requests have been given up,
late frames of those no longer remembered count against that budget. The default of `h2_streams` is not affected. Move:
pass it on to the engine. From reading, not run.

## SFTP

## Server

## STR-885 - An expired budget of one connection can pass for that of another

`Expired` in `straumr-server/src/time.rs` marks an error as a budget of the server's own that ran out, and
`exchange::phase_timeout` goes by it alone. The type is private, but errors that carry it reach the
application: a read timeout of an upgraded `web::blocking::Stream` keeps it (`for_application`), and
so does a `ConnectionError` made into an `io::Error`. If a stream of the caller's, given to one
of the `serve_connection` functions or returned by the accept hook of `tcp_with`, returns such an error from
its own read, the server takes it for its own timeout. A half-sent head is answered with a 408, and an upload is a
`BodyError::Timeout`, although the stream has failed and no budget here was up. It takes an
application that passes the error of one connection on through the stream of another, such as a tunnel
over an upgraded connection. Move: take the mark off, or wrap the error, where a read of the
stream returns it, in `Conn::read_unless` (`blocking/transport.rs`) and `Inlet::poll_stream`
(`web/runtime.rs`). The crate's own TLS and outbox streams give marked errors of their own on purpose and
must keep them. From reading, not reproduced.

## STR-902 - The server has a socket of its own that does what `TimedSocket` does

`straumr-server/src/blocking/endpoint.rs`, with `retry` in `time.rs`, and `straumr-time/src/socket.rs` each have a
socket that is non-blocking for as long as it is held, waits with `poll`, turns lingering off and hands Windows 64 KiB at a time.
The constants and their reasons are there twice, and the two have begun to differ. `TimedSocket` waits for room on a
`UnixStream` in steps of 100 ms, because Linux does not tell whoever waits there that the write side was shut down, or that the peer
reads no more. The server waits in one piece for up to its write timeout, although the
documentation of its `Socket` says that shutting a clone down ends whatever the driver waits for. That takes a Unix
socket whose peer has stopped reading, and a `shutdown(Write)` through a clone. The server's own stop shuts both sides and is not
known to have this. The other way round, only the server handles the end of the peer's input on Windows, which ends a wait for
room at once (`no_room_yet`), where `TimedSocket` pauses instead. An `EAGAIN` of `poll` itself is no fault in the server: `retry` asks
again. Move: one set of waits and constants in straumr-time, for both. The server needs its own clock, a look at the
stop between waits, and the registrations of its poller, so the loop itself may have to stay. If they stay apart, take the steps for a Unix socket over. From
reading, not reproduced.

## STR-908 - The HTTP/1.1 drivers for Tokio and memory tell a body's reader nothing of an impossible parser state

In `straumr-server/src/web/drive.rs`, `Upload::run` returns the `FailureCause::Internal` failure of `receive` ("parser
input full"), and `Upload::interim` that of a refused interim response, without recording anything in the `UploadState`.
A reader on another thread then gets `BodyError::Unavailable`, which says that the reply was over first or the request
was refused at its head. The blocking server records `BodyError::Invariant` for the same thing (`Upload::astray` in
`web/blocking.rs`). It takes a bug of ours elsewhere. Move: record `BodyError::Invariant` there too, and keep the
listener's cause `Internal`, which `lose_wire` would not. From reading, not reproduced.

## Channels, locks and wakes

## STR-795 - Require the event-listener that wakes outside its lock, once there is one

`event-listener`, under async-channel and async-lock, calls `wake()` with the `std::sync::Mutex`
of its list locked (`with_inner` around `notify` in its `intrusive.rs`, 5.4.2), and `register`
drops a replaced waker there. An executor that polls right inside `wake` locks up even if the
poll gets its message, since dropping the listener takes that lock. A waker that panics there
also leaves the count of notified listeners wrong. Tasks of a caller wait on such an event in: straumr-http, for the head of a response
(`session.rs`), the gate of a dial (`client/pool.rs`), the configured roots (`tls.rs`) and a DNS
permit (`socket.rs`); straumr-server, for a synchronous handler under `App::call` and for
`Reply::into_reader` (`web/sync.rs`), and for the `Body` of a request that was moved to another
executor (`web/body.rs`, `web/blocking.rs`); straumr-proxy, for logins and shared lookups (`logins.rs`,
`work.rs`). Tokio's scheduler and `block_on` never poll inside `wake`, so it takes another
executor, such as one inside an entered Tokio runtime. Locks and channels of our own are not
worth it for that. It is reported there (smol-rs/event-listener issue 168), with a fix in pull
request 172 that was not merged in December 2026. Once a release has it: check that it finishes
its list before any wake, also where a listener that is dropped passes its notification on, and
require that version in the manifests of straumr-http, straumr-server and straumr-proxy, for
`Cargo.lock` binds nobody else. From reading.

## STR-800 - The wake for the async-io reactor on Windows can go one day

`crates/straumr-http/src/socket/reactor.rs` follows every pending wait with a timer,
because `polling` 3.12.0 can miss that a socket is waited for (smol-rs/polling issue
271, with a fix in pull request 272 that was not merged in December 2026). Once a
release has the fix: require that version in the manifest of straumr-http, for
`Cargo.lock` binds nobody else, then remove `Rearm`. `AsyncIoStream` and
`tests/reactor.rs` can stay. An update of async-io or polling before that needs a look
at whether a new timer still notifies the reactor.

## Proxy
