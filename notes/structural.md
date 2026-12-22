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

## HTTP core

## STR-490 - A 205 goes out with content

RFC 9110 section 15.3.6 forbids a server to generate content in a 205.
`response_kind` in `straumr-http-core/src/status.rs` takes one for an ordinary
response, so `plan_response` in `server.rs` accepts it with a full or a streamed
body, where it refuses a 204 with one (`BodyNotAllowed`). A 205 has no content but
is framed like any other response, so it cannot simply be classed with the 204:
it needs `content-length: 0` or an empty chunked body. Move: refuse a 205 whose
declared body is not empty, for the server and the HTTP/2 side alike. To settle:
whether one declared as chunked is refused as well, which nobody can judge before
it ends. From reading, not run.

## TLS

## STR-500 - The ResponderID of an OCSP response is neither checked nor always right

RFC 6960 section 4.2.2.3 has `ResponderID` name the certificate whose key signed
the response. `OcspResponse::responses` in `straumr-tls/src/x509/ocsp.rs` reads
over it, and the check in `tls/pki/revocation.rs` never compares it with the signer
it authenticated. That lets nothing wrong through, since the signature and the
delegation carry the authority. But `OcspResponseBuilder` names the issuer in it
even if a delegated responder signs, so a strict client can refuse such a response.
Move: the builder names the responder it embeds, and the check compares the two.
To settle: whether real responders get it right. A hash of the key depends on how
the key is written. From reading, not run.

## STR-501 - A stapled OCSP response without nextUpdate never ages

`OcspCheckOptions::with_max_age` bounds a response that states no `nextUpdate`, and
the TLS checks (`check_staple` in `straumr-tls/src/tls/pki/revocation.rs`,
`says_revoked` in `system/staples.rs`) do not set it. So a `good` of any age passes,
and a server whose certificate was revoked since can go on stapling it. Leaving the
response out would do as well for that server, so this matters only once a client
can insist on one. Move: a limit for TLS. To settle: how long, and whether a
revocation should age too. From reading, not run.

## STR-502 - Having no certificate type in common gives the wrong alert

RFC 7250 section 4.2 has the server answer with `unsupported_certificate`.
`select_cert_type` in `straumr-tls/src/tls/codec/extension.rs` gives
`Error::HandshakeFailure`, whose alert is `handshake_failure`, and so does a client
whose server is silent about its raw key. rustls does the same. Move: a kind of
its own, with the design of the error types. From reading, not run.

## STR-503 - A client offers a raw public key that it does not have

RFC 7250 section 4.1 has a client leave out types it cannot provide. Both client
engines build `client_certificate_type` from `client_cert_type_preference` alone. So
one without `raw_public_key_spki` can be asked for a raw key and then sends no
certificate, where a server might have settled for its X.509 chain. Move: offer
what is configured, or have `build` refuse the preference, which
`a_client_offering_raw_public_keys_needs_a_pin` now expects to pass. From reading,
not run.

## STR-504 - A pinned leaf is refused if its server staples

With the exact certificate of a CA-issued leaf in the store and not its CA, every
stapled OCSP response refuses the server: nobody is there to judge it by, and RFC
6066 section 8 has a client abort over a response it asked for that does not
satisfy it. The client always asks (`ext::status_request_ocsp` in both client
engines of straumr-tls), so such a pin works only with servers that do not staple.
Move: do not ask if no path could judge the answer, or an explicit pin that waives
revocation. To settle: a store with pins and CAs both, where it is not known
beforehand which one will count. Shown by `a_staple_on_a_pinned_leaf_needs_its_ca`.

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
