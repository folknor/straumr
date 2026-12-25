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

Bench: N/A

## STR-913 - On Windows and macOS the limits that an extra root sets itself are left to the system

A root given to `SystemTrust::with_extra_roots` can limit the certificates below it, by name constraints, an extended
key usage, a path length or limits on policies. Where a `RootCertStore` holds it, the built-in search enforces them
(`PathState::anchor` in `straumr-tls/src/tls/pki/search.rs`). On the platform paths, `Extra` in `system/mod.rs` does not
keep them, and `system::judge` (`system/path.rs`) reads none of them. They rest on CryptoAPI and Security.framework, and
whether each applies the limits of a root that the caller supplied has not been checked. If one does not, a server
outside the names that a private root allows itself is accepted there and refused on Linux. It takes a caller who installs
such a root and an issuer below it that breaks its limits. Move: first a test with a constrained extra root on Windows and
macOS (CI). A check of our own, if one is needed, cannot go by the last certificate of the path being an extra root: the
system may trust that root by itself, and macOS leaves out an extra root that has keychain settings. It has to know that
the extra root is what supplied the trust. From reading, not run.

Bench: NONE - needs Windows and macOS, and is a question of right or wrong for a test there.

## STR-914 - An extra root that the system cannot read fails handshakes and not the constructor

`SystemTrust::with_extra_roots` reads a root with this crate's parser only. On Windows, `check` in
`straumr-tls/src/system/windows.rs` adds every extra root to a store on each handshake, and one that CryptoAPI calls
malformed is a `PlatformError`, so no server can be reached, those that Windows trusts by itself included. On macOS
`extra_certificate` (`macos.rs`) does the same for the roots that can matter to the server. It fails closed. It takes a
certificate on which the two parsers disagree, and none is known. Move: have the system read each root once in the
constructor, and report it as an `ExtraRootError`. From reading, not run.

Bench: NONE - needs Windows and macOS, and a root on which the two parsers disagree.

## HTTP

## SFTP

## Server

## STR-908 - The HTTP/1.1 drivers for Tokio and memory tell a body's reader nothing of an impossible parser state

In `straumr-server/src/web/drive.rs`, `Upload::run` returns the `FailureCause::Internal` failure of `receive` ("parser
input full"), and `Upload::interim` that of a refused interim response, without recording anything in the `UploadState`.
A reader on another thread then gets `BodyError::Unavailable`, which says that the reply was over first or the request
was refused at its head. The blocking server records `BodyError::Invariant` for the same thing (`Upload::astray` in
`web/blocking.rs`). It takes a bug of ours elsewhere. Move: record `BodyError::Invariant` there too, and keep the
listener's cause `Internal`, which `lose_wire` would not. From reading, not reproduced.

Bench: N/A

## STR-916 - The Tokio servers do not notice that a Unix socket will never have room again

Linux tells nobody who waits for room in a Unix stream socket that its write side was shut down, or that the peer has
shut down reading and keeps the socket open. Tokio's `UnixStream` waits for readiness and tries no write before it, so
`Socket::write` and `Line::poll_write` in `straumr-server/src/web/runtime.rs` hear of it only when a timeout ends the
wait, and so does a session's own write to the stream that an upgrade hands it. With `write_timeout` at `Duration::MAX`
and no `connection_timeout` nothing ends the server's wait, and the connection keeps its place for as long as the peer
keeps the socket. It takes a Unix listener (`Listener::Unix` or `runtime::Local`), both limits off, output that does not
fit into the socket, and a peer that calls `shutdown(Read)` without closing. With the default timeouts the wait ends in
time, and only the reason told is the timeout and not the broken pipe. The blocking servers and
`straumr_time::TimedSocket` try again every 100 ms for this. Move: the same retry in the Tokio driver, which has to get
past Tokio's cached readiness, since a poll alone makes no system call. From reading, not reproduced on Tokio.

Bench: PARTLY - `brokkr bench server-idle --server blocking,tokio --state stalled`, voluntary_switches_per_connection_s, is what a retry every 100 ms costs: the blocking server has it, the Tokio server would get it. Its clients never shut down reading, so the wait without an end does not show.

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

Bench: PARTLY - `brokkr bench http-callers --driver tokio,tokio-current --protocol h1,h2 --idle 64` (wall) for the head of a response, and `brokkr bench server-reply --driver tokio,tokio-multi --handler sync` (server_cpu_us_per_request) for synchronous handlers: what a new version costs. The lock-up needs an executor that polls inside `wake`, which no bench has.

## STR-800 - The wake for the async-io reactor on Windows can go one day

`crates/straumr-http/src/socket/reactor.rs` follows every pending wait with a timer,
because `polling` 3.12.0 can miss that a socket is waited for (smol-rs/polling issue
271, with a fix in pull request 272 that was not merged in December 2026). Once a
release has the fix: require that version in the manifest of straumr-http, for
`Cargo.lock` binds nobody else, then remove `Rearm`. `AsyncIoStream` and
`tests/reactor.rs` can stay. An update of async-io or polling before that needs a look
at whether a new timer still notifies the reactor.

Bench: NONE - needs Windows; http-callers with TCP there would show it.

## Proxy
