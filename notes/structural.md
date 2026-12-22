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

## Server

## STR-330 - A layer cannot wrap a reply's body without starting it

`Reply::into_reader` in `straumr-server/src/web/reply.rs` is the only way for a
layer to put something around a body, and it starts a synchronous one there and
then. So a producer runs for a HEAD request, for a head that the driver then
refuses, and for a reply that an outer layer throws away, all of which the
driver itself avoids, and a synchronous layer holds one place under
`App::max_workers` while its body needs a second. The layer also has to build the
head again. Move: a lazy `Reply::map_body` over the deferred start that `compress`
already uses (`Source::Transform`), with `compress` as its first user. To settle:
what it does with a buffered reply (one that answers a failed upload has to stay
buffered, and a 204 has no body), when a known length survives, how the check of
a body declared empty goes through it, and whether the blocking server can still
run a wrapped synchronous source in place. From reading, not run.

## TLS

## STR-480 - An OCSP response stapled on an issuer is not judged

In TLS 1.3 a server may staple an OCSP response on every certificate of its chain
(RFC 8446 section 4.4.2.1). `on_certificate` in
`straumr-tls/src/tls/conn/client.rs` checks the TLS framing of all of them and
keeps the leaf's. So a genuine, current response that says an intermediate on the
path is revoked is dropped, and the server accepted unless a CRL says the same.
The README says so. BoringSSL does the same. Move: keep every response with its
certificate and judge those on the path that was found, live, on resumption and in
`verify_server_with`. `Verifier::build_path` in `tls/pki/search.rs` takes the
intermediates as an unordered pool and returns only the leaf's issuer, so it would
have to return the path. To settle: what a response does that cannot be verified,
or that is for a certificate off the path; whether the search goes on to another
path when a response revokes an intermediate, as it does for a CRL; how
`PeerCertificates` shows them to a verifier; what CryptoAPI and Security.framework
are given; the signature budget with several delegated responders; what a stored
session keeps. From reading, not run.

## STR-481 - A client certificate type is settled without a request for one

RFC 7250 section 4.2 has a server leave out `client_certificate_type` when it does
not ask for a certificate. The TLS 1.3 server in
`straumr-tls/src/tls/conn/server.rs` answers a client's offer with
`ext::select_cert_type` and sends the selection in `EncryptedExtensions` whether
or not client authentication is configured. The client in `conn/client.rs` takes
it and never notices that no `CertificateRequest` follows. Nothing is wrongly
trusted. Move: the server answers only when it asks for a certificate, and the
client refuses a selection that no request followed, also under a PSK. To settle:
the same in the two TLS 1.2 engines, and whether real servers get it right. From
reading, not run.

## Proxy

## STR-401 - An inline PAC script of macOS is not read

System Configuration can hold the text of a script (`ProxyAutoConfigJavaScript`)
in place of its location. `straumr-proxy/src/system/macos.rs` reads the location
only, so such a machine gets `PacSource::Unreadable` and every lookup fails. That
is safe but useless. Move: read the text and run it with
`CFNetworkExecuteProxyAutoConfigurationScript`. The output of `scutil --proxy` is
split into lines here, which a script does not survive, so the settings would
have to come from `CFNetworkCopySystemProxySettings`. From reading, not run.

## STR-460 - A dial with several addresses forgets that one of them was silent

`DialError::or` in `straumr-http/src/socket/connect.rs` keeps the first of two
`Unreachable` errors. If one address refuses and another gets no answer until the
system gives up (`TimedOut`), which one is told depends on their order.
straumr-proxy takes a PAC server that refuses for one that is not there, and goes
on to the next source, while one that is silent is an error (`judge` in
`src/pac/script.rs`). With `pac_timeout` longer than the system's own patience a
server with both kinds of address can so be passed over. With the default three
seconds the deadline is first, and that is an error already. Move: silence
outweighs a refusal in `weight`, or is a kind of its own. From reading, not run.

## STR-470 - Two proxy tests count on getting a freed port back

`a_proxy_that_is_down_goes_last_but_not_behind_direct` in
`straumr-proxy/tests/tunnel.rs` binds a port, frees it to have a proxy that is
down, and binds it again to bring the proxy back. If something else took the port
in between, it returns, and passes without its second half.
`forward_health_tracks_establishing_the_proxy_connection` in `tests/http.rs` has
the same pattern. Test binaries run side by side in the local gate and in the
Windows and macOS workflows, so another test can take the port. Move: a proxy
that is down by other means, or a new attempt with another port, never a silent
pass. From reading, not run.

## SFTP

## STR-410 - The session clock of straumr-sftp cannot wake anybody

`SessionOptions::clock` in `straumr-sftp/src/types.rs` is a `fn() -> Instant`. The
drivers read deadlines on it and wait on another clock: Tokio's timer in
`driver/tokio.rs`, the system's (`Condvar::wait_timeout`, `thread::sleep`) in
`driver/blocking.rs`. With the default clock and Tokio time that runs, that is
right. A clock moved by hand past the deadline of an upload whose source is
silent wakes nobody, and under Tokio's paused time the default clock goes on by
itself. `Client::set_deadline` takes an instant whose clock is not named. The
other crates take an `Arc<dyn Clock>` and carry a `Cutoff`. Move: the same here,
with an `Alarm` in the Tokio driver, and in the blocking one a sleep of the clock
whose waker notifies the condition variable under its mutex. In the same change,
`Client::bounded_deadline` ends a phase at once when its end does not fit the
clock, and `startup_deadline` refuses the session, where `straumr_time` saturates
at the last instant. From reading, not run.
