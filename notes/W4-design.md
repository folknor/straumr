# W4: one policy per role, three profiles

The design of item W4 of `notes/post-quantum-plan.md`, settled between its first
implementer and the sparring partner (codex session `01a29ec4-cebd-7562-823f-d4fd1c31e9f3`).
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
   Under PRIVATE and the ban on 256-bit authentication a rule that does not refuse every P-256
   issuer fails at `build`. Extended Master Secret stays a setting of the builder. Switching it off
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

## The public API, exactly

In `straumr-tls/src/tls/policy.rs`, new:

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPolicy(/* private */);
impl ClientPolicy {
    pub fn public() -> Self;                       // also Default
    pub fn private() -> Self;
    pub fn versions(self, only: &[ProtocolVersion]) -> Self;
    pub fn tls13_only(self) -> Self;
    pub fn key_exchange_groups(self, only: &[NamedGroup]) -> Self;
    pub fn hybrid_only(self) -> Self;
    pub fn no_256_bit_key_exchange(self) -> Self;
    pub fn no_256_bit_authentication(self) -> Self;
    pub fn cipher_suites(self, only: &[SupportedCipherSuite]) -> Self;
    pub fn min_rsa_bits(self, bits: u32) -> Self;
    pub fn issuers(self, issuers: IssuerPolicy) -> Self;
    pub fn first_shares(self, only: &[NamedGroup]) -> Self;
}
pub struct ServerPolicy(/* the same, without first_shares */);
impl ServerPolicy { pub fn follow_client_cipher_order(self) -> Self; }
```

`ClientPolicy` is built. Both wrap one private `Requested`, which holds the permitted sets
themselves and no record of the calls: every narrowing removes from them, so there is nothing to
interpret and no flag for the ban on 256-bit authentication. Suites, first shares and the issuer
rule are `Option`s, since what they are by default depends on the CPU or on the final sets. The
profile stays beside them, to ask whether a thing that is named is in it at all. The defaults of
the groups stay in `groups.rs`, beside the rule for shares, and `Profile` refers to them.
`ClientPolicy::offer(&self) -> Result<Offer, ConfigError>` is public.

What narrowings do together:

- What is permitted, and whether the policy can be used, does not depend on the order of the
  calls: sets intersect. The order of the suites is that of the last call that gave one, and the
  last `issuers` counts. If several calls are at fault, the first fault that was found is reported.
- A named thing is held against the profile, not against what is left of it. The rules
  (`hybrid_only`, the two bans) name nothing, so they never fail for what the profile lacks.
- An empty intersection is `NoUsableGroups`, `NoUsableCipherSuites` or `NoUsableVersions`. The
  last is new: the text of `UnsupportedVersion` is false for two lists that exclude each other.
  A version outside the profile, TLS 1.1 too, is `NotInProfile`, so `UnsupportedVersion` goes with
  the old builder.
- These faults are kept from the call on, as nothing later can mend them. A plan that fails is
  not: PUBLIC with TLS 1.2 alone, no 256-bit authentication and no RSA offers nothing, and offers
  P-384 once the groups are P-384 alone. Shares and issuers are judged at the end as well.
- `min_rsa_bits` below the floor of the profile changes nothing, and nothing at all on PRIVATE.
- `issuers` replaces what an earlier call said. Left out, it is `IssuerPolicy::default()` in
  PUBLIC, and `refuse_p256()` where no P-256 signature is permitted on certificates: PRIVATE and
  the ban. There a rule that does not always refuse is `NotInProfile(Issuers)`, whichever was
  called first.
- `first_shares` calls intersect. The result is judged once, at `build`, against what
  the final groups share by default, W1's fallback to the first group included: X25519 can be
  named if X25519 is the only group, and not beside P-384. It is judged with TLS 1.2 alone too.

`SignaturePolicy::private()` beside `modern()`. The ban takes every P-256 pair out of both uses
of `modern()`: a crate-private `without_curve(CurveId)`. Both are built.

In `config.rs`, one private `Common` (clock, rng, crls, verification_time, alpn, record_size_limit,
Extended Master Secret, key_log, certificate_verifier) in two configurations and two builders.
A macro writes the setters of `Common` for both. No type parameter.

```rust
ClientConfig::builder(policy: ClientPolicy) -> ClientConfigBuilder
  // Common, and: roots, server_name, identity(Identity), request_stapled_crl, platform_verifier,
  // system_trust, dangerously_accept_invalid_{certificates,hostnames}, issuers(IssuerPolicy)
ClientConfig::{to_builder, with_server_name, server_policy, alpn_protocols, entropy_source, offer,
  requires_extended_master_secret}
ServerConfig::builder(policy: ServerPolicy, identity: Identity) -> ServerConfigBuilder
  // Common, and: identity(Identity), which drops the staples, client_auth, stapled_crl,
  // stapled_ocsp_response, issuers(IssuerPolicy)
ServerConfig::{to_builder, client_policy, alpn_protocols, entropy_source, identity}
Identity::new(chain: Vec<Vec<u8>>, key: SigningKey) -> Result<Identity, ConfigError>
Identity::with_signer(chain, signer: Arc<dyn HandshakeSigner>) -> Result<Identity, ConfigError>
Identity::{chain(&self) -> &CertChain, is_external(&self) -> bool}
#[non_exhaustive] pub struct Offer {
    pub versions: Vec<ProtocolVersion>, pub groups: Vec<NamedGroup>,
    pub first_shares: Vec<NamedGroup>, pub cipher_suites: Vec<SupportedCipherSuite>,
    pub signature_schemes: Vec<SignatureScheme>,
    pub certificate_schemes: Option<Vec<SignatureScheme>>,   // None: no such extension
}
```

**No policy is ever replaced.** A builder gets its policy when it is made and keeps it, through
`to_builder` too. Otherwise an override that looks like a tightening would drop the narrowings
made before it. `issuers` on a builder changes only that part, with the rules above.

A client that verifies builds without a server name: the ureq connector keeps such a
configuration. `MissingServerName` stays with `Connection::client`.

`Identity` checks this: the chain is not empty and no entry is, the leaf can be read, and the
key is the leaf's where it is known. An intermediate is not read. `is_external` is true for both
kinds of external signer, and the listeners of straumr-server refuse both, as they cannot wait
for either. Crate tests get a `#[cfg(test)]` constructor for an identity with the wrong key, or
`a_peer_without_the_key_of_its_certificate_is_no_bad_certificate` cannot be written.

`SigningKey::External` stays the manual way, through `Identity::new`. `build` works the plan
out, so `Connection::{client, server}` cannot fail over the policy any more.
`ConfigError::{MissingIdentity, InvertedVersions, KeyShareNotOffered,
ExternalSigningRequiresTls13}` go.

TLS 1.2 is off with an external signer, in both roles, so also with an optional identity of a
client. That comes before the shared schemes, the advice on certificates and the rule for h2 are
worked out. With no other version left it is `IdentityNotPermitted`.

A server version is off if the identity cannot sign in it, or in TLS 1.2 if no suite is for its
kind of key. If nothing is left: `IdentityNotPermitted` if the policy has no signature for it in any
requested version, else `NoUsableCipherSuites`. The identity of a client never filters suites.

New:

- `NotInProfile(PolicySetting)`: an enum of settings, without values (rule 6 of
  `reference/error-model.md`). `Versions`, `KeyExchangeGroups`, `CipherSuites`, `FirstShares` and
  `Issuers` are built. Link 3 adds one for Extended Master Secret switched off, one for
  certificates that are not checked and one for names that are not. A verifier that ruling 10
  excludes is `PlatformVerifierConflict`.
- `IdentityNotPermitted`: no version is left in which the policy lets this identity sign. In
  place of `NoSigningScheme`.
- `Http2NeedsTls13`: ruling 8, with a text that names `tls13_only`.

`Error::{NothingInCommon(Negotiated), OfferRefused(OfferRefused)}`: `Negotiated` is `Group`,
`CipherSuite`, `SignatureScheme` or `PskOnly`, sent as `handshake_failure`. `OfferRefused` has
`alert()`, `offer()`, `after_retry()`. `Error::peer_alert() -> Option<AlertDescription>`.
`HandshakeFailure` stays for the rest. In TLS 1.2 a client whose groups leave out the curve of the
server's certificate is `NothingInCommon(Group)`, whose text speaks of certificates too, and one
without `signature_algorithms` is `SignatureScheme`. In TLS 1.3 that stays `MissingExtension`.
`offer()` is that of the first hello. `after_retry()` is `None`, or the group that was asked for, if
any: `Option<Option<NamedGroup>>` behind an enum with names.

Outside:

- `TlsConnector::with_policy(ClientPolicy)` is new, `issuer_policy` stays, and both drop the
  cached configuration.
- straumr-http: `TlsPolicy::with_client_policy(ClientPolicy)` is for the constructors that make
  the configuration themselves. Together with `custom`, whose factory returns
  `io::Result<ClientConfig>` with a policy of its own, it is `InvalidInput` before the dial.
  `with_issuer_policy` stays and works on both, through the builder's `issuers`.
- The proxy and WebSocket dialers pass a `TlsPolicy` on. Origin and proxy keep their own.
- straumr-server: `Acceptor::{new, private}` take an `Identity`, and `with_config` a whole
  `ServerConfig`. `From<straumr_server::tls::Identity> for straumr_tls::tls::Identity`, so that
  somebody can make one. The test of a refused swap uses a P-256 identity on a PRIVATE acceptor.
- `x509::Certificate::loopback_server*` generates P-384.

## Links

Each leaves the tree green and commits. `reference/error-model.md` is binding, and
public error types are listed in `straumr-family-tests/tests/errors.rs`. Every public API
change goes into `notes/bifrost-migration.md`.

1. **The plan.** Done, see "State" below.
2. **The policy of a client.** Done, see "State" below. Nothing uses it yet but `offer()`. The old
   builder is as it was: it can say things that no profile has, and cannot be built on
   `Requested`.
3. **The two configurations** (large, every crate). `ServerPolicy`, `Identity`, `Config` and
   `ConfigBuilder` go with every caller in the same change; rulings 2, 8, 9, 10, 13 and 14;
   `Acceptor`, `TlsPolicy`, `TlsConnector`, P-384 for what is generated. Callers beyond the
   obvious: `straumr-tls/src/{roots.rs, system/mod.rs, tls/signer.rs, x509/identity.rs}`;
   `tests/openssl.rs`, which forces P-256 on both ends (a success for our client, a refusal by
   our server) and signs with P-521 and PKCS#1 SHA-512 (refusals in both directions now); the
   retry test of `straumr-server/tests/tls.rs` (no first shares instead of X25519);
   `devtools/bench` (the share sets `x25519` and `hybrid-x25519-p256` cannot be said any more:
   remove them and their documentation, and tell the user, who was to run them on the Xeon).
   Crate tests that need more than a profile get a `#[cfg(test)]` constructor of a policy.
   Integration tests cannot use it. If this link is too large for one agent, it is split by
   crate last: straumr-tls has to be whole first, and the tree is red until the end.
4. **Exact tests per profile** (medium): the offer, and the refusal of P-256, X25519 and
   Ed25519 as leaf, issuer, handshake signature and key exchange, in each version where they
   apply. Delegated OCSP responders with P-256 under PRIVATE and the ban. A CRL is signed by the issuer
   of the certificate, whose key is refused before that, so its gate is tested by itself.
5. **Green agent**: the survey again only if the default offer changed after link 1,
   README and HANDSHAKE, the state in the plan, where the sentence that an inexpressible
   combination is an error is amended by ruling 5, and this file.

## State

Commit `f9b28b1` fixed STR-742, STR-744 and half of STR-743. Link 1 is `5c4249e` and closed
STR-740, 741 and 743.

The surveyed peers were tried with the offer of link 1, which has no 0x0603 for handshakes: 113 of 115
completed, with the same groups and versions as under W1. The other two refuse TCP.

Link 1 built rulings 3, 4 (PUBLIC), 5, 6, 7, 11 and 12 behind the old API:

- `tls/plan.rs`: `Wanted` is what is permitted, `ClientPlan`, `ServerPlan` and
  `CertificateRequestPlan` what comes of it. `Config::{client_plan, server_plan}` make
  them from the old settings, which is the place where the policies go in. The engines
  read nothing else for their offers; `EngineCommon` has only what verifies.
- The TLS 1.2 client reads its offer from the hello that was sent, after a downgrade too.
- `system/path.rs` judges every key and pair by `SignaturePolicy::modern()`, whatever the
  `IssuerPolicy` says. `Config::validate` still compares the whole policy with `modern()`
  beside a platform verifier. With the policies it is the chain set that counts.
- `every_choice_of_a_server_is_acceptable` in `plan.rs` compares the planner with a search over
  every offer. Extend it with the planner, never loosen it.
- Not yet: the identity against the handshake set (a P-521 key can still sign, and PKCS#1 with
  SHA-512 is still produced), h2.

Link 2 built the policy of a client in `tls/policy.rs`, on session
`01a29eed-ebcb-7992-8a67-66a7c377a423`. The default offer did not change, which
`the_public_profile_is_what_a_configuration_offers_by_default` holds. `ClientPlan` has
`NamedGroup` and `SupportedCipherSuite` in place of numbers of the wire, and the engines convert
when they encode. So an `Offer` is a copy of the plan with nothing lost, and
`an_offer_is_what_the_hello_says` reads the hello back to compare.

## Where link 3 starts

The tree is green, and `Config` with its builder is untouched. In this order:

1. `policy.rs`: `Profile::PublicServer` with `NamedGroup::SERVER`, `ServerPolicy` over the same
   `Requested`, and the order of the client's suites. Its setters are one line each, like those of
   `ClientPolicy`. The rustdoc of `ClientPolicy` and `notes/bifrost-migration.md` say that no
   configuration takes one yet: those sentences go.
2. `config.rs`: the two configurations. `Requested::client_plan` becomes the place that takes the
   versions which the identity leaves, and there is one like it for servers. Everything that asks
   `Config::{client_plan, server_plan, validate}` moves to the plan that `build` keeps.
3. The callers, in the order of the list under link 3 above.

What the code does today that a direct translation would get wrong:

- `ClientConfig::offer` is the plan of the configuration and never `policy.offer()`. An external
  signer turns TLS 1.2 off, which takes the PKCS#1 schemes out of the list for handshakes. They
  stay in the advice on certificates. Under the ban, 0x0403 leaves that advice as well.
- That an identity has some permitted signature is not enough. `SigningKey::schemes` still lists
  PKCS#1 with SHA-512, and `negotiate` takes it if the peer lists nothing else. The schemes of the
  real leaf that the handshake set permits go into the plan for each version, and the four places
  that choose read those: `ServerConfig12::signature_scheme`,
  `ClientConnection12::suitable_client_cert_scheme`, `ServerConfig::negotiate_sig_scheme`,
  `EngineIdentity::scheme_for_request`. They are not `ClientPlan::schemes`, which is about the
  server's signature: a client that offers RSA suites alone can still sign with P-384.
- `TlsConnector::base` applies its `IssuerPolicy` always, by default the one that accepts P-256.
  Under PRIVATE that would fail, and a refusal in the policy would be lost. It has to be an
  `Option`, as in straumr-http.
- straumr-http's `TlsPolicy::config` builds first and applies the issuer rule after. A rule that
  is needed for the policy to build has to be in before the first `build`.
- `TlsPolicy::{with_roots, with_system_trust, dangerously_accept_invalid_certificates}` go through
  `custom` inside. A test for "has a factory" would refuse a `ClientPolicy` beside all of them.
- Ruling 10 compares the chain set of PUBLIC with the RSA floor in it. The floor is not among the
  permitted pairs of a `SignaturePolicy`, so `min_rsa_bits(4096)` beside a native verifier has to
  be looked for.
- After a retry that names a group, the share is for that one, even where `first_shares` left it
  out. A retry with nothing but a cookie repeats the shares. `offer()` is about the first hello.
- Ruling 13 needs to know whether a real ServerHello was processed. The negotiated suite says so.
  The version does not: a TLS 1.3 client reports it from the start, and a retry alone commits
  `ClientSelector` to TLS 1.3.
