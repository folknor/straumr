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

## STR-660 - An inner app gives an upload a new limit

`App::dispatch` in straumr-server's `web/app.rs` sets `req.body.budget` to the limit of its
own route. An app that is called with a request of another one, whose route or layer has
read part of a chunked upload already, so lets through what that one's limit had left
over and more. `Body::collect` only tightens a budget. Move: take the smaller of what is
left and the route's limit, which is right for a fresh body too, since that has none.
`BodyBudget::admit` has to be asked with the route's own limit before that, because the
declared length does not shrink with what was read. To settle: whether a limit should
follow an upload into a request that a layer makes from it. From reading.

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

## STR-670 - Users of straumr-http cannot set the issuer policy without building the configuration

`TlsPolicy` in `straumr-http/src/tls.rs` has overrides for Extended Master Secret, entropy
and the clock that hold for every constructor. `straumr_tls::tls::IssuerPolicy` can only
be set with `TlsPolicy::custom`, which gives up `with_roots`, `with_system_trust` and the
lazily loaded default. Two groups will want it before W4 of the post-quantum plan: whoever
exercises `refuse_p256()` before the default changes in March 2027, and whoever has a
private P-256 authority after it. The proxy and WebSocket dialers share the type. Move:
one more override there, applied like the others in `TlsPolicy::config`.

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

## STR-640 - TLS 1.2 can advertise a record size limit that version does not have

RFC 8449 section 4 allows a `record_size_limit` of 16384 in TLS 1.2 and one more in
TLS 1.3, for the inner content type, and says not to send more than the version allows. `RecordSizeLimit` takes 16385, and
`build_client_hello` in `straumr-tls/src/tls/conn/client12.rs` and `send_server_hello`
in `server12.rs` write it as it is. A strict client may refuse the server for it. What
is sent and accepted afterwards is bounded correctly. Move: clamp it where a TLS 1.2
engine writes it. A hello for both versions may name 16385. From reading, not run.

## STR-641 - Empty lists that the TLS grammar does not allow are accepted and can be sent

`CertificateRequest12::decode` in `straumr-tls/src/tls/codec/handshake12.rs` takes an
empty list of certificate types and a distinguished name of no bytes, where RFC 5246
section 7.4.4 wants at least one. The client then goes on without a certificate instead
of `decode_error`. And a `SignaturePolicy` that permits nothing builds a configuration
whose hello, or request for a client certificate, has an empty list of signature
schemes, which RFC 8446 section 4.2.3 does not allow. Move: refuse the first in the
decoder and the second in `Config::validate`. The policy of W4 in the post-quantum plan
settles the second anyway. From reading, not run.

## Proxy

## STR-401 - An inline PAC script of macOS is not read

System Configuration can hold the text of a script (`ProxyAutoConfigJavaScript`)
in place of its location. `straumr-proxy/src/system/macos.rs` reads the location
only, so such a machine gets `PacSource::Unreadable` and every lookup fails. That
is safe but useless. Move: read the text and run it with
`CFNetworkExecuteProxyAutoConfigurationScript`. The output of `scutil --proxy` is
split into lines here, which a script does not survive, so the settings would
have to come from `CFNetworkCopySystemProxySettings`. From reading, not run.
