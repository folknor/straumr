# Moving away from elliptic curves

As of 2026-12-31, use `hybrid_only()` where recorded traffic must stay
confidential for years. Both peers need TLS 1.3 and a common hybrid. For new
private trust anchors that must last beyond 2028, choose ML-DSA.

## What changes when

The [joint statement of ODNI, ONCD, NSA, CISA and NIST](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
of 2026-12-30 reports mathematical findings that put some traditional public-key
cryptography at risk. It calls for a rapid transition away from prime-field
elliptic curves except P-384 and P-521. It names P-256 and Ed25519.
Curve25519, used by X25519, falls in that class by our reading. The statement
gives no deadline and does not establish a practical break. The exceptions
give no guarantee of safety.

[NIST's transition guidance](https://csrc.nist.gov/projects/crypto-transitions),
[timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines) and
[algorithm table](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv)
give the following dates. These are NIST policy dates. Straumr does not
change its offers by the clock.

| When | Effect |
|---|---|
| 2026-12-30 | NIST deprecates curves below 384 bits, including P-256 and Ed25519, and recommends migrating now. Deprecation calls for risk assessment while use is still allowed. |
| After 2027-12-31 | NIST disallows these curves for new protection, including P-256 key agreement and signing. Legacy verification and recomputing keys for already protected information remain possible. |
| After 2028-12-31 | NIST deprecates P-384 and P-521 key agreement and signatures, and RSA signatures with keys of at least 2048 bits. |
| After 2032-12-31 | NIST plans generally to disallow quantum-vulnerable public-key algorithms. Its table lists ML-KEM and ML-DSA as acceptable throughout. |

Public certificate authorities face an earlier change. For 2027-03-15,
[Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
[plans](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)
to reject P-256 CA keys on paths to its root store, including cross-certificates.
Chrome excludes locally trusted private PKIs from this change.
[Mozilla](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c)
announced that Firefox would reject public paths with P-256 signatures or
P-256 CA keys on that date. Neither announcement excludes a leaf solely for
having a P-256 key. Chrome says that it may move its date forward at short
notice. Straumr still defaults to `IssuerPolicy::accept_p256()`.
See [issuer controls](tls-trust.md#restricting-p-256-certificate-authorities).

## Why X25519 stays in a hybrid

Our reading of [SP 800-56A Rev. 3, appendix D](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf)
and the algorithm table is that plain X25519 is already disallowed for new
key establishment under those rules. Curve25519 is absent from the listed
parameters. We would not apply the P-256 grace period to it.

We read [SP 800-227, section 4.6.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf)
and [IR 8547, sections 3.2.1 and 4.1.2](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
as allowing X25519MLKEM768 under the hybrid rule. An approved combination
can include an unapproved classical input alongside an approved ML-KEM input.
This is our interpretation. We claim no NIST approval of the named TLS group
or certification of this implementation.

## Choosing a TLS policy

Both public roles prefer X25519MLKEM768, then SecP384r1MLKEM1024, then
P-384. The public client initially sends shares for the first and third.
The larger hybrid would add a 1665-byte share to every first hello. A server
that prefers it requests a retry. A public server never selects standalone
X25519 or P-256. With TLS 1.2 it accepts only P-384 for exchange.

Only the public client also offers X25519 and P-256, last, because some public
servers have nothing better. On 2026-12-31
github.com, ghcr.io and directory.peppol.eu completed verified OpenSSL 4.0.3
handshakes with the five public groups. All three sent a handshake failure
alert when offered just the two hybrids and P-384, the groups left by
`ClientPolicy::public().no_256_bit_key_exchange()`. Both offers included
initial shares for X25519MLKEM768 and P-384, with HTTP/2 and HTTP/1.1 in ALPN.
They refused the two hybrids alone as well, which is what `hybrid_only()` offers.
In TLS 1.2
the same list also limits the server certificate curve.

With HTTP/2 and TLS 1.2 the client requires
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and either P-256 or P-384.
Allowing P-384 to replace P-256 deliberately departs from
[RFC 9113 section 9.2.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-9.2.2).
An otherwise compliant peer may have no group in common. Straumr servers
select HTTP/2 only in TLS 1.3.

An offer is no guarantee. Check `Connection::handshake_info()`. With plain
ECDHE, including P-384, breaking the curve later could expose recorded
sessions. A hybrid adds ML-KEM protection for the shared secret. It cannot
prevent impersonation with a forged certificate or handshake signature.
To exclude P-256 authentication separately, use `no_256_bit_authentication()`.

## Private authentication

The private defaults pair SecP384r1MLKEM1024 with P-384 authentication.
For new anchors needed beyond 2028 use `private_with` and
`PrivateAuthentication::MlDsa` on both ends. Use `P384OrMlDsa` during
migration only if either signature is sufficient. It does not require both.

We keep P-384 as the default for now because ML-DSA alone would put all
authentication on lattice assumptions. Change the default at the first of
these triggers.

- When composite classical and ML-DSA signatures have assigned TLS code points
  and a second implementation for interoperability tests, move to composites.
- When replacing deployed keys and anchors would take the time remaining
  before an applicable deadline, move to ML-DSA if composites are unavailable.
- If credible published results put 384-bit curves below about 120 bits of
  security, move to ML-DSA alone.
