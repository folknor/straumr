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

## Server

## STR-560 - Keepalive probes of an accepted connection have no pause on Windows

`TcpOptions::apply` in `straumr-server/src/lib.rs` gives socket2 a keepalive time and no
interval. On Windows socket2 0.6 passes the missing one on as zero
(`SIO_KEEPALIVE_VALS`), so a peer that is quiet and far away can lose its connection
before its answer to the first probe arrives. The Tokio listener asks for keepalive by
default. A report on the same call with both values zero is valkey-glide issue 7783. Move:
as `prepare` in straumr-http's `socket/connect.rs` does it, `with_interval` of one second
under `cfg(windows)`, and a test that reads the values back from an accepted socket, as
`straumr-http/tests/keepalive.rs` does. socket2's unreleased pull request 717 sets
milliseconds where Windows takes seconds, which such a test also catches. From reading,
not run.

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

## STR-550 - Every requested key update gets an answer of its own

RFC 8446 section 4.6.3 lets an endpoint that was asked for a KeyUpdate several times
while it was silent answer once. The engine joins only the requests of one `feed`
(`receive_key_update` in `tls/conn/record13.rs`). While output is blocked and input is
still read, each request that comes with a little data adds another answer, up to the
64 KiB at which the drivers stop reading. When the peer goes on, more than
`MAX_CONSECUTIVE_KEY_UPDATES` of them arrive in a row, and a peer that is this crate
fails with `PeerFlood`. Seen in a test of `TlsStream`. An answer that is still in the
engine's queue could cover the later requests.

## STR-610 - A TLS 1.2 peer can refuse the ECDSA signature it asked for

TLS 1.2 and 1.3 give the same scheme numbers to different algorithms: ECDSA with a hash
and any curve, and with the curve fixed too. `SignaturePolicy::advertises` in
`straumr-tls/src/signature_registry/mod.rs` looks up the TLS 1.3 one for either version,
while `verify_signature_tls12` in `tls/crypto/sign.rs` asks the policy for the any-curve
one. A policy that permits `EcdsaP256Sha256` alone therefore offers 0x0403 over TLS 1.2
and then refuses it with `DisallowedSignature`. One that permits the any-curve entry
alone offers nothing, so a peer that signs with it is refused before the policy is asked.
Nothing wrong is accepted. The `CertificateRequest` of a TLS 1.2 server has the same fault
by another way: `tls/crypto/sign.rs` lists the `tls_schemes` of the permitted algorithms,
and the any-curve ones have none. Move: one mapping from scheme to algorithm for each
version, for every offer and every check. A hello for both versions has to consider both,
and the policy of the negotiated one still decides. `certificate_schemes` calls
`advertises` too, for chain signatures, and needs its own answer.
`a_signature_outside_the_policy_names_the_algorithm` shows the first half in both roles.
The rest is from reading.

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

## STR-590 - A dropped Tokio download can still change its local file

`download_file` of the Tokio driver opens, truncates and writes the local file through
`tokio::fs`, which runs each step on a blocking thread and lets it finish when the
future is dropped (`open_download` and `TokioFile` in straumr-sftp's `local.rs`).
Drop a download, or let its deadline pass, while `set_len(0)` is on its way there.
Start it again and let it succeed. If the old job runs last it empties the file, and
the caller has a success and a full checkpoint. A write that was on its way can land
late too. From reading.

Move: the client keeps what is still going on with a local file, and the next
operation that uses the file, or any next operation, waits for it first, as it does
for requests to the server. A sink of the caller's own needs a sentence in the rustdoc
about what a dropped future may leave going on.
