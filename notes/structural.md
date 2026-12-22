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

## STR-760 - The signature of an external signer goes out unchecked

`provide_signature` of both TLS 1.3 engines in `straumr-tls/src/tls/conn` puts the bytes it is
given into the `CertificateVerify`. A signer with another key than the leaf's, or one with a
fault, is found out by the peer only, and a faulty RSA signature on the wire can give the
key away. `HandshakeSigner::public_key_spki` is optional, so nothing else catches it. Move:
verify it under the leaf key with `verify_signature` and fail locally. From a review, not run.

## STR-761 - Nobody looks at the algorithms of our own chain

An identity can have a chain that is signed with SHA-1, or a leaf whose key usage has no
`digitalSignature`. RFC 8446 section 4.4.2.2 wants neither from a server without explicit
support of the peer. Only a TLS 1.2 client compares its chain with what the server listed.
Move: refuse such a chain when the identity is made. From a review, not run.

## STR-750 - X25519Error of straumr-tls is exhaustive

`X25519Error` in `straumr-tls/src/ec/x25519.rs` has no `#[non_exhaustive]`, as
`reference/error-model.md` wants it of an error type that can grow and says that it lacks. In
the same directory the documentation of `CurveId::order_bits` in `curves.rs` links to
`SignaturePolicy::min_ec_bits`, which is gone. Left open because `ec/` belonged to another
item. Move: add the attribute, take both out of the texts, and remove `order_bits` if
nobody uses it.

## STR-710 - P-384 has no precomputed table for its base point, and most clients pay for it

A client that offers TLS 1.3 with the default groups shares a P-384 key in its first hello,
even if the server then takes the hybrid or TLS 1.2.
`mul_generator` in `straumr-tls/src/ec/weierstrass.rs` is the general constant-time
multiplication, which builds its table of 16 points anew each time, while P-256 has a precomputed table (`ec/p256_gtable.rs`) and
X25519 one of its own. On a Ryzen 9 9950X3D2 that share takes about 220 of the 240 us of a
first ClientHello (`brokkr bench tls-key-exchange`); it is probably several times as much on
Sandy Bridge, where nobody has measured it. A server that settles on P-384 pays it as well,
and so does every P-384 signature. Move: a fixed-base table for P-384, read by a masked scan
of whole rows as the one for P-256 is, which saves all the doublings. P-521 could share the
code. The general multiplication of the peer's point stays as it is.

## Proxy

## STR-401 - An inline PAC script of macOS is not read

System Configuration can hold the text of a script (`ProxyAutoConfigJavaScript`)
in place of its location. `straumr-proxy/src/system/macos.rs` reads the location
only, so such a machine gets `PacSource::Unreadable` and every lookup fails. That
is safe but useless. Move: read the text and run it with
`CFNetworkExecuteProxyAutoConfigurationScript`. The output of `scutil --proxy` is
split into lines here, which a script does not survive, so the settings would
have to come from `CFNetworkCopySystemProxySettings`. From reading, not run.
