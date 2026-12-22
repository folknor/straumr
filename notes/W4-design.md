# W4: one policy per role, three profiles

The design of item W4 of `notes/post-quantum-plan.md`, settled between its first
implementer and the sparring partner (session `01a29ec4-cebd-7562-823f-d4fd1c31e9f3`).
The last link deletes this file.

## Shape

```rust
ClientConfig::builder(ClientPolicy::public())            // or ::private()
ServerConfig::builder(ServerPolicy::public(), identity)  // or ::private()
Connection::client(&ClientConfig)
Connection::server(&ServerConfig)
```

Two policy types and two configuration types, so that a server without an identity, a
server name on a server, or a role found out late cannot be written. Rejected: a
`profile()` beside the old setters (two authorities over the algorithms), one type with
the role in it at run time, and the profile as a type parameter (it infects every
holder of a configuration for checks that `build` makes as well).

A configuration keeps the policy as requested AND the plan resolved from it. Engines
read only the plan. `to_builder` and a replaced identity start from the policy: a
plan resolved for an RSA identity has lost the ECDSA suites that the next identity needs.

## Rulings

1. **Narrowings** only take away, compose, and do not depend on their order:
   `versions(&[..])`, `tls13_only`, `key_exchange_groups(&[..])` (a set, in the order of the
   profile), `hybrid_only`, `no_256_bit_key_exchange`, `no_256_bit_authentication`,
   `cipher_suites(&[..])` (in the order given), `min_rsa_bits(n)` (the highest counts;
   above `MAX_RSA_BITS` no RSA is left), `issuers(IssuerPolicy)`. Client only:
   `first_shares(&[..])`, a subset of what is shared by default, or none. Server only:
   `follow_client_cipher_order`. Naming what the profile does not have fails at `build`.
2. `IssuerPolicy` is the one part that can be set both ways, in PUBLIC, as W2 decided.
   Under PRIVATE and the ban on 256-bit authentication anything but `refuse_p256` fails
   at `build`. Extended Master Secret stays a setting of the builder. Switching it off
   with PRIVATE fails.
3. `SignaturePolicy` stays the set of (algorithm, use) that X.509, OCSP and CRL checks
   take by themselves. No configuration takes one. It has no floor for curves. A key is
   admitted for a use if some permitted operation of that use can be made with it. Two
   uses are enough: OCSP responders and CRL signers count as chain. Who may issue,
   respond or sign CRLs is a separate question.
4. **PUBLIC**, handshakes: RSA from 2048 bits (PSS, and PKCS#1 with SHA-256 and SHA-384
   in TLS 1.2), P-256 and P-384 with SHA-256 or SHA-384. No P-521, and no ECDSA with
   SHA-512: 0x0603 is P-521 in TLS 1.3, and leaving it out in TLS 1.2 alone as well is a
   decision of the profile. Chains: P-521 and PKCS#1 with SHA-512 too.
   **PRIVATE**: TLS 1.3, X25519MLKEM768 alone, handshakes P-384 with SHA-384, chains P-384
   with SHA-256, SHA-384 or SHA-512. No RSA, P-521 or P-256.
5. **The offer of a client** says only what it accepts, as far as handshakes go.
   Given, in this order: keep the requested groups, keep TLS 1.3, offer as much as possible.
   - TLS 1.3 is offered if it has a group, a suite and a permitted scheme.
   - In TLS 1.2 the group list says which curves a server key may be on. An ECDSA scheme is
     safe there if the list has a signing curve and every such curve is permitted with
     the hash.
   - TLS 1.2 ECDSA suites are offered if every ECDSA scheme that TLS 1.3 lists is safe in
     TLS 1.2 too, or, without TLS 1.3, if one is. There has to be at least one either way.
   - TLS 1.2 RSA suites are offered if an RSA scheme is permitted. PKCS#1 in a hello for
     both versions is legal and means nothing in TLS 1.3.
   - A version with nothing left is off. No version left is an error.
   It must not be done by deleting until nothing changes: a scheme that was unsafe
   because of a suite is safe again once that suite is gone. The offer can grow when the
   policy shrinks: with P-256 out of the groups, P-384 authentication can be said again.
6. What the wire has no words for is enforced on the real key, for every profile alike: RSA
   sizes, and the curve of a client's key in TLS 1.2.
7. `signature_algorithms_cert` is advice. A value stays if some offered version means
   something permitted by it. Under `refuse_p256` with TLS 1.3 alone 0x0403 goes.
8. **h2** with TLS 1.2 in the resolved offer needs P-256 in the groups and
   `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (RFC 9113 section 9.2.2), or `build` fails. A
   server never selects h2 in TLS 1.2. A list that this empties still counts as
   configured: a client that offers ALPN gets `no_application_protocol`.
9. **Identities.** `Identity::new(chain, key)` checks chain, leaf and key at once. Private
   fields, and the chain is no `Option`. At `build` the real leaf key with each scheme is held
   against the handshake set of the version, for local and external signers and for
   both roles. ECDSA keys keep producing the natural hash of their curve only.
10. **Trust**, four contracts:
    - Built in: path, signatures, CRL and OCSP signers are all under the policy.
    - Native system (Windows, macOS): only with the chain set of PUBLIC as it is, plus an
      `IssuerPolicy`. Anything narrower is `PlatformVerifierConflict`, since the
      adapters do not hand over what the system had on revocation and trust lists. Every key but the
      server's own, in every simple chain, and the operation of every pair are judged after
      its verdict, whatever the `IssuerPolicy` exempts.
    - Opaque `platform_verifier`: the algorithms of the chain are its decision. Same condition,
      and no `IssuerPolicy`. The leaf key and the handshake signature stay ours.
    - Unchecked: nobody decides. Not with PRIVATE. The issuer rule does not apply, and is
      accepted as before. A higher RSA floor and the ban are allowed: they hold for the leaf.
    The hostname exemption is refused with PRIVATE too.
11. `verify_server_with` and `verify_client_with` judge under the policy they are given and
    nothing else. Intersecting signature sets is wrong: it can drop the CRL that revokes.
    Beside the built-in verifier they can only refuse. They can find another path than
    it did, which the documentation has to say.
12. A TLS 1.2 client declines to send a chain with a certificate signed by an algorithm the
    server did not list (RFC 5246 section 7.4.4), the ones that signed themselves aside, so
    that a pinned one still works with servers that did not list it. What cannot be read or
    named is not listed. Otherwise it reveals its identity in the clear and can break a
    handshake that the server would have completed without a certificate.
13. **Errors.** A server that finds nothing in common says in what: group, suite, scheme, or a PSK
    without a key share.
    A client that gets a fatal alert before a ServerHello reports the alert and its offer,
    and whether there was a retry. `Error::peer_alert()` answers for that and for
    `AlertReceived`. Enrich the error after the engine has classified the alert
    (`conn/common.rs::drive13` and `straumr-http/src/error.rs::is_peer_alert` match
    `AlertReceived`). One `feed` can hold a ServerHello and an alert after it.
14. A client can be asked what it offers.

## Links

Each leaves the tree green and commits. `reference/error-model.md` is binding, and
public error types are listed in `straumr-family-tests/tests/errors.rs`. Every public API
change goes into `notes/bifrost-migration.md`.

1. **The plan.** Done, see "State" below.
2. **The public API** (large). Policy types, the two configuration types,
   `Identity`, rulings 1, 2, 8, 9, 10, 13 and 14, `Acceptor::new` with PUBLIC SERVER and
   `Acceptor::private`, generated identities on P-384, `TlsPolicy` and the ureq connector with
   a `ClientPolicy`, and every caller. The old surface goes in the same change: `Config`,
   `ConfigBuilder::{versions, min_version, max_version, tls_only, cipher_suites,
   key_exchange_groups, key_shares, signature_policy, min_rsa_key_bits, issuer_policy,
   prefer_server_cipher_order, identity, try_identity, replace_identity, private_key,
   try_private_key}`. Callers beyond the obvious: `straumr-tls/src/{roots.rs, system/mod.rs,
   tls/signer.rs, x509/identity.rs}`, `tests/openssl.rs` (P-521 identities, PKCS#1 SHA-512,
   shares the profiles forbid: keep them as refusals), the retry test of
   `straumr-server/tests/tls.rs` (no first shares instead of X25519), `devtools/bench` (the
   share sets `x25519` and `hybrid-x25519-p256` cannot be said any more: remove them and their
   documentation, and tell the user, who was to run it on the Xeon).
   Crate tests that need more than a profile get a `#[cfg(test)]` constructor of a policy.
3. **Exact tests per profile** (medium): the offer, and the refusal of P-256, X25519 and
   Ed25519 as leaf, issuer, handshake signature and key exchange, in each version.
4. **Green agent**: the survey again (`post-quantum-plan.md` under W1, both tests),
   README and HANDSHAKE, the state in the plan, STR-741 and 743, this file.

## State

Commit `f9b28b1` fixed STR-742, STR-744 and half of STR-743.

Link 1 built rulings 3, 4 (PUBLIC), 5, 6, 7, 11 and 12 behind the old API:

- `tls/plan.rs`: `Wanted` is what is asked for, `ClientPlan`, `ServerPlan` and
  `CertificateRequestPlan` what comes of it. `Config::{client_plan, server_plan}` make
  them from the old settings, which is the place where the policies go in. The engines
  read nothing else for their offers; `EngineCommon` has only what verifies.
- The TLS 1.2 client reads its offer from the hello that was sent, after a downgrade too.
- `system/path.rs` judges every key and pair by `SignaturePolicy::modern()`, whatever the
  `IssuerPolicy` says. `Config::validate` still compares the whole policy with `modern()`
  beside a platform verifier. With the policies it is the chain set that counts.
- Not yet: `SignaturePolicy::private()`, the identity against the handshake set (a P-521 key
  can still sign, and PKCS#1 with SHA-512 is still produced), h2.
