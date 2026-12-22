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

## STR-530 - A connect refused for its own port counts as an unreachable peer

`DialError::connecting` in `straumr-http/src/socket/connect.rs` makes every error it
does not know `Unreachable`, `AddrInUse` among them. macOS gives that from `connect`
before anything is sent if the pair of addresses and ports is still taken, by a
connection in `TIME_WAIT` for one. Nothing was learnt about the peer, and straumr-proxy
goes on to the next route or marks a proxy down for it. (Its own search for PAC scripts,
where such an error would pass a server over, is not built on macOS.) Linux reports an
exhausted port range as `AddrNotAvailable`, which is `NoRoute`. Move: classify it by
itself, tested by kind like the others. To settle: `Local`, after which a proxy
connector tries no other route, or `NoRoute`; whether another try with another port is
better than either. From reading XNU and this crate, not run.

## STR-531 - An HTTP/2 server is not told that its head ended the stream

`ServerConn::send_headers` in `straumr-http-core/src/h2/conn/server.rs` ends the stream
by itself for `HEAD`, 204, 205 and 304, whatever `end_stream` said, and returns `()`. A
driver that goes on to `send_data` gets `Ended` or `UnknownStream`, or has to know the
rule itself. The HTTP/1.1 side answers with a `BodyPlan`. Move: return what follows, an
interim head, nothing, a body or a tunnel, so that a driver starts no producer in vain.
From reading, not run.

## HTTP

## STR-520 - Two HTTP tests wait for a timeout on macOS where they mean a refusal

`a_dead_address_gives_way` in `straumr-http/src/socket.rs` and `driver_policy` in
`tests/driver.rs` hold a socket that is bound and does not listen, for an address
that refuses. macOS drops what comes for such a socket, so the connection times
out: the first took 8 seconds in a macOS run, where Linux takes none. Both pass,
since they take any failure to connect, but what they show there is silence.
Move: `ClosedPort` of `straumr-test-support`, which refuses on every system.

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
