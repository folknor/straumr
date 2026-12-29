# Design reading: `tls-surface`

Scope: what an application sees and sets on TLS in `crates/straumr-tls/src/tls` (connections,
configuration, policies, identities, signers, key log, peeking, limits, errors) and
`crates/straumr-tls/src/lib.rs`. I followed questions into `conn/`, `codec/`, `crypto/`, `trust.rs`,
`stream/`, `connector.rs`, `signature_registry`, `straumr-diagnostics`, `straumr-http/src/tls.rs` and
`straumr-server/src/tls.rs`.

Everything here comes from reading. Nothing was built or run. Unless a path says otherwise, paths are
relative to `crates/straumr-tls/src/tls`.

## Summary

The small pieces are in good shape: `ProtocolFault` and its alert, `Bound`, `group_rows!`,
`Versions`, and the typestates in `conn/peer.rs` and `conn/completion.rs`. The problems are one level
up, in how settings, identities, connections and errors are cut. I found no wrong accept.

In the order I would do them:

1. **Give the way an identity signs one type** (A1). Three modes are spread over `(SigningKey,
   Option<Arc<dyn HandshakeSigner>>)` and re-derived in at least seven places. One pair of paths
   already disagrees on the alert.
2. **Take the server name out of `ClientConfig`, and move trust settings into the trust they belong
   to** (A2, A3). Two public errors, two connector checks and several "conflict" variants then have
   nothing to report. A silent no-op also goes away: CRLs beside
   `dangerously_accept_invalid_certificates`.
3. **Split `Error` by what is over** (A4). One enum holds terminal failures, retryable backpressure
   and API misuse, and only prose says which is which.
4. **Decide whether HTTP/2 runs over TLS 1.2** (B1). Client, server and the documentation of
   `ALPN_H2` give three different answers.
5. **Make "opening" one public, protocol-owned stage** (C1). It would replace `ServerSelector`,
   `peek_client_hello` and `ClientHelloPeeker`, and let a server choose its configuration by hello
   without reading the hello twice.
6. **Put compiled configuration in one module with one form per role** (C2), and split `ConfigError`
   (A5).
7. **Stop building different production types under `cfg(test)`** (C3, B5). `EngineIdentity` and
   `Identity::leaf_key` have other types in tests than in the shipped crate.

---

## A. Axes that should be types

### A1. How an identity signs

`Identity` (`identity.rs`) holds `key: Arc<SigningKey>` and `signer: Option<Arc<dyn
HandshakeSigner>>`. The three real modes are combinations of the two:

| mode | `key` | `signer` |
|---|---|---|
| in this process | `Rsa`/`Ecdsa`/`MlDsa` | `None` |
| signer plugin | `External { schemes }` | `Some` |
| by hand | `External { schemes }` | `None` |

The fourth combination, a local key with a signer, is representable. `External` is a "signing key"
without a key, so every consumer has to work out the mode again:

- `Identity::is_external` and `Identity::check_automatic`
- `Source13::of` (`policy.rs`), then `SigningMode` in `PreparedSigner::reserve` (`crypto/sign.rs`),
  which falls back to `Source13::of` again if there is no TLS 1.3 capability
- `matches!(config.identity.key(), SigningKey::External { .. })` in `on_client_hello`
  (`conn/server.rs`), which does not use the `Source13` that was compiled for it
- `SigningKey::supports_signing_version` and `SigningKey::sign`, which returns `UnsupportedKeyType`
  for `External` and `InappropriateState` if a seeded key gets no randomness
- `SigningKey::public_key`, which is `Option` for this case alone
- `LocalSigner::new`, which has `ConfigError::LocalKeyRequired` for this case alone
- `Connection::drive_signer`, where a missing signer means signing by hand

Consequences:

- `ConfigError::ManualSigner`, `check_automatic_signing` (twice) and `Error::ManualSignatureRequired`
  exist so that a driver can find out late that nobody will sign. `TlsPolicy::client`
  (straumr-http) and `prepare` (straumr-server) both have to remember to ask. `TlsStream::new` does
  not ask, and fails in the middle of a handshake.
- Wrapping a local key in `LocalSigner` turns TLS 1.2 off, because it becomes `External`. That is
  documented, but it follows from the encoding: `is_local()` says that the signer never suspends, and
  nothing in the engine uses that.
- **The same failure gets two alerts.** An RSA or ML-DSA failure of a key held directly is
  `Error::RsaSigning`/`MlDsaSigning`, sent as `handshake_failure`. Through `LocalSigner` it is
  `SignerFailed`, sent as `internal_error`. `Error::OwnSignatureInvalid` is `internal_error` in both.

Proposal:

```rust
enum Signing {
    Local(LocalKey),                                  // Rsa | Ecdsa | MlDsa, always has a public key
    Device(Arc<dyn HandshakeSigner>, UsableSchemes),
    Manual(UsableSchemes),
}
```

`LocalKey` replaces the public `SigningKey` and has no external variant. `LocalSigner` and
`LocalKeyRequired` can go: `drive` already handles local keys. Compile the mode and the schemes into
one `Capability` per version. `Identity::exclusion` then becomes the error side of the function that
computes the capability, and no longer a second pass that explains an empty list. For signing by hand,
either make it a separate entry point (`Connection::client_manual`), or have `Connection` carry the
mode so that `TlsStream` constructors take only connections that sign for themselves.

### A2. The server name belongs to a connection

`opts.rs` says "The server name belongs to individual connections", and the engines take it that way.
The public API puts `Option<ReferenceName>` in `ClientConfig` and `pending_name: Option<String>` in
the builder. What that costs:

- A configuration that verifies can be built without a name and cannot be used.
  `Error::MissingServerName` is raised in five places: `Connection::client`,
  `Platform::verify` (`trust.rs`), `PeerCertificates::verify_with` (`config/evidence.rs`),
  `server_verdict` (`conn/peer/evaluate.rs`) and `Machine::verify` (`system/machine.rs`). All but the
  first are for a case that the first has excluded, or for unchecked trust.
- `TlsPolicy::custom` in straumr-http has to compare `config.server_name()` with the name it dials, and
  has the public error `WrongServerName` for a mismatch.
- The ureq connector documents that the name in the configuration "is replaced".
- The builder needs a second, unparsed name and a rule for which one wins.

Proposal: `Connection::client(&config, peer)` where `peer` is a `ReferenceName`. For unchecked trust
offer a separate constructor, or `ServerPeer::{Named(ReferenceName), Unnamed}`, where `Unnamed` is
refused in that one place. Remove `server_name`, `reference_name`, `with_server_name`,
`MissingServerName` and `WrongServerName`.

### A3. Trust settings that only some kinds of trust can use

`Common` (`config.rs`) holds `crls`, `verification_time` and `certificate_verifier` for both roles and
every kind of trust. Which of them mean anything depends on a value held elsewhere, so it is checked
afterwards:

- `PlatformConflict::{AdditionalVerifier, Crls, VerificationTime}` refuses them beside a platform
  verifier.
- `ConfigError::ClientAuthRequired` refuses verifier and CRLs on a server that asks for no
  certificates. `without_client_auth` has to clear two fields of another struct to stay valid.
- **`ServerAuth::Dangerous` is not asked at all.** `ClientSettings::check_trust` returns `Ok` for
  everything but `Platform` once the private profile is dealt with. CRLs configured beside
  `Trust::dangerously_accept_invalid_certificates` are never read: `server_verdict` takes the
  `leaf_key` path. The same question, "is this setting inert under this trust", gets an error for one
  kind of trust and silence for the other. The documentation of the dangerous constructor does say that
  revocation is not checked, but a caller who sets both gets no sign of it.

Proposal: `Trust::Builtin { roots, names, crls, time, extra }`, `Trust::Platform { verifier, names }`,
`Trust::Unchecked { extra }`, and `ClientAuth { roots, demand, limit, crls, time, extra }`. The three
conflicts, `ClientAuthRequired` and the special case in `without_client_auth` cannot be expressed then.
`ServerAuth` and `VerificationPlan` already have almost this shape and become one type.

`clock` and `verification_time: Option<Time>` are also one axis, "what time certificates are judged
at". `ServerConfig::clock` says it returns "the clock that the certificates of clients are checked by",
which is not true if a time is pinned. An `enum JudgedAt { Clock(Arc<dyn WallClock>), Pinned(Time) }`
says it. The acceptor's certificate aging wants the wall clock and should ask for that by name.

### A4. `Error` does not say whether the connection survived

One `Error` is returned by `client`, `drive`, `feed`, `send`, `close`, `provide_signature`,
`request_key_update`, `tls_exporter` and `verify_with`. It mixes:

- terminal failures (`Protocol`, `Certificate`, `BadRecordMac`, ...)
- an end brought by the peer (`AlertReceived`, `OfferRefused`)
- retryable or harmless refusals: `OutputBufferFull`, `ManualSignatureRequired`, `Exporter`,
  `InappropriateState`
- `Limit`, which is **either**: `WriteKeyRecords` from `send` leaves the connection usable ("a smaller
  write ... can still fit"), while every inbound limit ends it
- errors that belong to the stream driver: `Truncated`, `OutputQueued`, `Limit(QuietBytes)`

A caller cannot branch on that without reading the documentation of each variant. The crate feels it
too:

- `Error::alert` has to be total, so it gives alerts to things that are never sent:
  `Exporter(_) => illegal_parameter`, `QuietBytes => internal_error` ("No alert is sent" in its own
  documentation), `OutputBufferFull`, `AlertReceived`.
- The private `StreamStop { error, send: bool }` carries what `Error` cannot, and the public methods
  drop it.
- "Is this failure answered with an alert" is decided in `StreamStop::answers`, in the `Fatal` arm of
  `Engine::drain`, and by `matches!(error, Error::AlertReceived(_))` in `ServerSelector::feed`.

Proposal: `Failure` (terminal, with `alert()` and `class()`) for what ends a connection, and errors per
operation for the rest: `SendError::{NotOpen, OutputFull, KeySpent { records }, Failed(Failure)}`,
`ExporterFault` directly, `SignatureError`. `drive` returns signing by hand as a `Step`, as it does for
a device, and not as an error. `StreamStop` becomes `enum Ending { Tell(Failure), Abandon(Failure) }`.

`Connection::send` and `request_key_update` also go through `session.live_mut()` and not through
`Session::advance`. An `Internal` failure while sealing is therefore returned, latched in the output,
and leaves the session live with its secrets, where the same failure from `close` ends it. The split
above forces that to be decided.

### A5. `ConfigError` stands for every local refusal

It has more than thirty variants and is the error of functions that can fail in one way:
`RecordSizeLimit::new`, `CertificateMessageLimit::new`, `Trust::roots`, `ClientAuth::new`,
`LocalSigner::new`, `check_automatic_signing`, `with_alpn`. It includes `ConnectorIdentity` and
`ConnectorAlpn`, which only the optional `ureq` connector raises.

The identity part has three vocabularies:

1. `ConfigError::Identity*`
2. `IdentityProblem`, returned by `Identity::from_signing_key`. It wraps `ConfigError` and states the
   index twice, in `Certificate { index, cause: IdentityCertificate { index, .. } }`. It is public and
   returned as an error, but implements neither `Display` nor `Error`, and is not `non_exhaustive`.
   `Identity::with_signer` has no counterpart that returns it.
3. `IdentityField`/`IdentityError` in `straumr-server/src/tls.rs`, which maps `IdentityProblem` again

Proposal: an `IdentityError { part, reason }` owned by `identity.rs` and used by all constructors and
by straumr-server unchanged, a `StapleError`, small errors for the limits, a `ConnectorError` in
`connector.rs`, and a `ConfigError` with only what `build` can find.

### A6. Two version types, and the open one is used where only the closed one is valid

`version.rs` has `ProtocolVersion` (any wire value, including SSL 3.0 and unknown codes), `Version`
(`Tls12 | Tls13`) and `Versions` (a set). Decisions about a negotiated version mostly take the open
type: `find_by_tls_scheme`, `verify_signature`, `SigningKey::sign`, `preferences`,
`supports_signing_version`, `Identity::schemes`, `Identity::exclusion`, `select_alpn`,
`default_suites`, `SuiteParams::version`, `HandshakeInfo::version`. They need `_ => false` arms or
compare with one version and mean the other by "not equal". `EngineIdentity::negotiate` takes `Version`
while `sign`, called right after it with the same fact, takes `ProtocolVersion`.

Publicly, `ClientPolicy::versions(&[ProtocolVersion])` accepts `SSLv3` and reports it at `build`.

Proposal: make the closed type public as `TlsVersion`, use it everywhere behind the codec, and keep
`ProtocolVersion` for what a peer said. `ConfigError::IdentityNotPermitted { tls12, tls13 }` can become
a list of `(TlsVersion, IdentityExclusion)`.

### A7. Known groups travel as wire groups through the engines

The compiled plan has typed `NamedGroup`s. `groups::wire`/`wire12` turn them into wire numbers for the
engine configurations. The engines then convert back with `from_wire` and call a miss
`InternalFault::UnsupportedGroup`: in `KeyExchange::select` and `after_retry` (`codec/offer.rs`),
`crypto/kex/tls13.rs`, `ServerConfig12::key_exchange`, and `Engine::step`, where the failure is found
after the handshake is otherwise complete. `Observations.group` is a wire group for the same reason,
so `Connection::negotiated_group` converts once more.

Keep the typed group in plans, engine configurations, shares and observations, and convert when
encoding and when matching a peer's list. The fault then has no source left.

### A8. Record size limits: ours and the peer's are one type

`RecordSizeLimit` is both the limit we announce and the one the peer announces. They bound opposite
directions and lie side by side: `Records12::{peer_record_size_limit, inbound_record_size_limit}`, the
tuple returned by `ConnectionCore::record_size_limits`, and the tuple `(peer, ours)` in the TLS 1.2
client. Swapping them compiles. `send_cap` is only right for the peer's and `accepts_inbound` only for
ours, and both are on the one type. Parsing a peer's limit also builds a `ConfigError` and throws it
away. Two newtypes over one range check settle it.

### A9. Chain positions

`ChainIndex` and `OcspIndex` exist and `CertificateError` uses them. The accessors that take the
position do not: `PeerCertificates::ocsp_response(index: usize)` and
`Connection::peer_ocsp_response(index: usize)`, although `CertificateError::ocsp_position` says it is
"for" the first of these. The indices in `ConfigError::Identity*` and `IdentityExclusion` are plain
`usize` too. The two types are defined in `straumr-diagnostics` and re-exported from `tls`; they are
facts of X.509 and belong in the TLS crate, with a conversion for events.

### A10. ALPN protocols and the SNI

- ALPN names are `Vec<Vec<u8>>` everywhere in public. `AlpnName` and `AlpnList` are internal and only
  for servers; a client keeps unchecked bytes until `build`. straumr-server and straumr-http each have
  a `Protocol` enum with its own `alpn()` mapping. A public `AlpnProtocol` with checked length and the
  constants `H2` and `HTTP_11` moves `ConfigError::AlpnName` to the constructor and removes the byte
  comparisons.
- `ClientHelloInfo::server_name` is `Option<String>`, `Connection::peer_server_name` an `Option<&str>`,
  and `Info::server_name` in straumr-server copies it. It is raw peer text, not normalised, in the same
  shape as a checked name, although `DnsName` exists and `Info` tells users to compare it with `Host`.
  Return a type that keeps the raw text and offers `as_dns_name() -> Result<DnsName, _>`.

### A11. The key log says "failed" in optional fields

`KeyLogStatus` and `Event::TlsKeyLogFailed` describe one outcome as `write: Option<ErrorKind>`, `flush:
Option<ErrorKind>` and `exhausted: bool`, with impossible combinations. `KeyLogStatus::stopped` does
not say why: allowance spent, or the writer panicked. In the second case `Batch::drop` stops the sink
and **no event is reported**, so a key log that stops for good after a panic is only visible to who
polls `status()`. Use `enum KeyLogEnd { Exhausted, Unwound }` and an outcome for write and flush, and
report both ends. The `sink: usize` number deserves a newtype like the other ids in
`straumr-diagnostics`. On systems other than Unix and Windows, `open_private` fails with prose in place
of a `KeyLogRefusal`.

### A12. Smaller ones

- `ClientAuth::new(roots, required: bool)`, `require_extended_master_secret(bool)` and `Common::check
  (private: bool)` take bare booleans. The first is a security choice at a call site that reads
  `new(roots, true)`.
- `ConfigError::Http2Baseline { missing_p256: bool, missing_suite: bool }` permits "nothing is
  missing", and prints "missing true".
- Messages for operators print `Debug` of internal names: `NotInProfile` prints `X25519MlKem768` where
  `NamedGroup::name` has the IANA name, `IdentityNotPermitted` prints `SigningMode`, and the long form
  of `OfferRefused` prints certificate schemes as numbers inside `SignatureScheme(..)` beside handshake
  schemes with their names. `IdentityExclusion` and `NamedGroup` need `Display`.
- `Negotiated` is the name of what the two sides do **not** have in common. `Mismatch` would match
  `TlsMismatch` in the diagnostics, and frees the name for what was negotiated (C4).
- `UnknownCode` is public in a private module and not re-exported, so it can be met in a match and not
  named.

---

## B. Decisions made in more than one place

### B1. May HTTP/2 run over TLS 1.2? They disagree

- `lib.rs`, on `ALPN_H2`: "This stack negotiates it only with TLS 1.3."
- Server: `select_alpn` (`conn/common.rs`) never selects `h2` in TLS 1.2.
- Client: `ClientSettings::resolve` permits `h2` with TLS 1.2 if P-256 and
  `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` are offered (`Http2Baseline`). `check_alpn` in the TLS 1.2
  client accepts `h2` as an answer. `Protocol::negotiated` in
  `straumr-http/src/transport/negotiation.rs` looks at the protocol name alone and goes on with HTTP/2.

So the documentation is wrong for clients, and nothing ties the three together. Decide it once, as a
method on the protocol type of A10, for example `AlpnProtocol::permitted_in(TlsVersion)`, used by
selection, by the check of the answer and by the configuration. If the answer is "TLS 1.3 only",
`Http2Baseline` goes and the client must refuse `h2` in a TLS 1.2 ServerHello. If it is "yes under RFC
9113", correct the documentation and state why the server is stricter.

### B2. Which alert and which class a failure of ours has

Three tables answer "whose fault is this":

- `Error::alert` and `TlsLimit::alert` (`error.rs`)
- `TlsFailure::class`, `TlsFailure::level` and `TlsFailureLimit::class` in
  `straumr-diagnostics/src/tls.rs`
- `Session::signing` (`connection/session.rs`), which sends `internal_error` for every failure of a
  signing step and does not ask the error

They disagree today:

- `InternalFault` is `Internal`/`Local` to the diagnostics ("a bug in straumr"), while `Error::alert`
  tells the peer `illegal_parameter` for `MissingTrafficSecrets`, `KeyExchangeCurve` and
  `SchemeWithoutVerifier`, `unexpected_message` for `MissingApplicationEpoch`, `unsupported_extension`
  for `MissingRecordSizeLimit`, `record_overflow` for `RecordLength` and `RecordSeal`, and
  `handshake_failure` for the rest. Those alerts blame the peer for our bug. `internal_error` is the
  alert for all of them. The test `local_failures_keep_their_alerts` pins the present table, so it was
  carried along, not chosen for each case.
- The local signer pair in A1: `handshake_failure` or `internal_error` for one failure.

The owner of class and alert should be the failure type in the TLS crate, with one table.

### B3. The meaning of TLS errors is owned by the diagnostics crate

`Error::into_io` picks the public `io::ErrorKind` from `self.diagnostic().class()`, and
`connector/failure.rs` sorts `UreqFailure::{Connection, Peer, Local}` by the same call. A change to an
event vocabulary in `straumr-diagnostics` therefore changes the API behaviour of the TLS crate. It
should run the other way: `Error::class()` in `tls`, and the diagnostic made from it.

The parallel enums are part of this: `TlsLimit`/`TlsFailureLimit`, `Negotiated`/`TlsMismatch`,
`RetryRequest`/`TlsRetry`. For limits the facts about one bound are in four places: its number in
`limits.rs`, its name, text and alert in `error.rs`, its class in `straumr-diagnostics`, and its number
again in the documentation of `TlsLimit`. One table macro in the style of `described!` with number,
text, alert and class would hold them, and generate the documentation.

### B4. What the private profile forbids

The answer is spread over `Requested` (versions, groups, suites, shares), `IssuerPolicy::resolve`
(issuers), `Common::check(private)` (Extended Master Secret) and `ClientSettings::check_trust`
(unchecked certificates and names). The last three get the profile as a boolean through
`is_private()`. A new setting that weakens authentication is refused only if whoever adds it thinks of
it: nothing exhaustive asks the profile. Have the profile own one `admits(&self, setting:
PolicySetting) -> bool` with an exhaustive match, and have configuration ask it for each setting that
is present.

### B5. Which schemes a key can sign with, once for production and once for tests

Production goes through `Identity::schemes`: preferences of the key, then `find_by_tls_scheme` and
`SignaturePolicy::permits` with the real leaf key. The engine tests go through `EngineIdentity::from_key`
(`opts.rs`), which uses a second implementation that exists only under `cfg(test)` in `crypto/sign.rs`:
`LeafRsaForm`, `leaf_rsa_form`, `leaf_permits`, `SigningKey::leaf_form`, `SigningKey::schemes`,
`SigningKey::negotiate`. It answers a security question by its own rules, asks no policy, and has
special cases for leaves that do not parse. The engine tests of `rsa_pss_pss_*`, of PKCS#1 fallback and
of mTLS therefore exercise a decision that is not shipped. Build engine fixtures from `Identity` and a
policy and delete the copy.

### B6. Which groups count as better

`NamedGroup::is_256_bit_curve` and `NamedGroup::shared_by_default` (`groups.rs`) are two exhaustive
tables that are each other's negation, and the documentation derives the second from the first. Write
`shared_by_default` as `!is_256_bit_curve()`, or put the fact in `group_rows!`. A new group could
otherwise be put on one side in one table and not in the other.

Whether TLS 1.2 has a group is asked by one method, but applied many times: `Offer::new` and
`ServerPlan::new` filter with the same `if versions == Versions::Tls12` block, `ServerConfig12::new`
filters again with `wire12`, `Ephemerals` filters by `Curve::of`, and `prove12` checks again. The
check on the peer's choice in `prove12` is right to stay. The others disappear if the plan has a list
per version (C2).

### B7. How large an encoded staple is

`check_staples` adds 8 and 4 bytes and `check_status` adds 4 (`codec/extension.rs`), and
`Identity::checked` adds 5 for each certificate. The encoders are elsewhere (`certificate_status_ocsp`,
`CertificateList::encode`), and `with_len_u16`/`with_len_u24` **panic** if a body does not fit. A change
of framing without a change of these sums would turn a configuration into a panic in a handshake. I
found the sums right today. Either have the encoder give its length and compare that, or encode the
server's certificate entry when the configuration is built, as `AlpnOffer` already does for the ALPN
extension. The second also saves encoding the chain for each connection.

### B8. What a closed connection still does

`Engine` and `ServerSelector` each have a state machine for close, abort, alert outcome and exporter
state, and `Remains` is a third holder of the results. The outcomes for abort after close and for the
exporter agree. One does not: after `close()` before the first hello, a server for one version has an
engine that still reads, so `drive` gives `WantRead`, while a server for both has none and gives
`InappropriateState`. `Connection::close` documents this as a property of "a server still waiting to
select a version", but it follows from which class stands behind the facade. `ServerSelector::end_with`
also frames an alert record by hand beside the two record layers. C1 removes the second state machine.

### B9. When a key log is reported

`with_alpn` on the server exists, in part, so that "a key log is not reported again". The client has no
such path. `TlsConnector::new` rebuilds the configuration to set ALPN and reports `TlsKeyLogEnabled` a
second time. `TlsPolicy::config` in straumr-http rebuilds a factory's configuration on every connection
if any override is set, so each connection reports it twice: once in the factory and once in the
rebuild. The question is "is this a new configuration or a variant", and only the server answers it.
With ALPN and name out of the compiled part (A2, C2) a variant needs no `build`.

The same rebuild has a cost: for its own sources `TlsPolicy::config` calls `build` on every dial and so
compiles policy, offer and engines each time, though only name and ALPN differ.

### B10. Numbers in prose, held in step by a test

`published_limits_match_the_engines` (`limits.rs`) includes source files and Markdown as strings and
looks for phrases such as "queue past 4 MiB". It pins only some. Of the numbers in the documentation of
`TlsLimit`, it checks 4 MiB of plaintext but not 64 KiB for the ClientHello, 64 KiB for version
selection, 64 extensions, 128 KiB, 8 KiB, 1024 messages, 32 empty records, 64 updates or 1 MiB. The
messages of `RecordRule::PlaintextLength` and `InnerPlaintextLength` have their numbers typed in, which
the test does check, and so have those of `ExporterFault`, which it does not. Generate the text from the constants (B3).

---

## C. Structure

### C1. Opening a server connection is protocol work, and the API has it twice

`ServerOpening` (`conn/opening.rs`) already does the right thing: it reads the plaintext records up to
the hello, keeps the decoded hello, and hands both to an engine that goes on from there. Only
`ServerSelector` uses that. The public way to choose a configuration by SNI or ALPN is
`peek_client_hello` or `ClientHelloPeeker`: decode the hello, give out two fields, and have the caller
keep up to 407 KiB of wire bytes to feed them to a `Connection` that decodes them again. No other crate
in the workspace uses either, and `straumr_server::tls::Acceptor` can serve one identity only.

Proposal:

```rust
let mut opening = Opening::new();
match opening.feed(bytes)? {
    Opened::More => ...,
    Opened::Hello(hello) => {            // borrows the decoded offer
        let config = choose(hello.server_name(), hello.alpn(), hello.signature_schemes());
        let conn = hello.accept(&config)?;   // no second decode, nothing to replay
    }
}
```

`Connection::server(&config)` is then an opening with the choice made in advance. The peeker, the 407
KiB rule and its arithmetic in `limits.rs`, and `ServerSelector` go. The hello can show versions, groups
and schemes, which choosing between an RSA and an ECDSA identity needs and `ClientHelloInfo` does not
have. straumr-server gets a place for selection by name.

`select.rs` belongs in `conn/` either way. It decides versions, bounds replay, classifies alerts and
writes records. The facade should not.

### C2. A configuration passes through five shapes in five files

For a client: `ClientSettings` and `Common` (`config.rs`) → `Requested`, `Resolved`, `Capability` and
`SigningSchemes` (`policy.rs`) → `Offer::new` (`plan.rs`) → `ClientEngines` (`config/compile.rs`) →
`ClientCommon`, `EngineCommon` and `EngineIdentity` (`opts.rs`) → `conn::ClientConfig` and
`conn::ClientConfig12`. The last two are both `{ common, plan }` and differ only in a test hook.
`EngineCommon` copies six fields of `Common` one by one, and "Exhaustive, so that no setting is
forgotten" appears three times to guard that copying.

Signs that the cuts are not at the seams:

- `policy.rs` imports `plan::{ServerPlan, Wanted}` and `plan.rs` imports `policy::Offer`. The type
  `Offer` is defined in one and constructed in the other.
- `Resolved`, `Capability`, `Source13` and `SigningSchemes` in `policy.rs` are results, not policy.
- `opts.rs` is described as inputs of engines, and holds negotiation of our own signature
  (`negotiate`), its check (`check_own_signature`) and the TLS 1.2 rule for disclosing a chain
  (`chain_is_listed`).
- `ClientConfig` keeps `settings` and `engines`, and its accessors read some facts from one and some
  from the other: `entropy_source` from the engines, `requires_extended_master_secret` from the
  settings. The connector and tests reach through both.
- There are two `ClientConfig` and two `ServerConfig` types, and `conn` code has to qualify them.
- `ClientConfigBuilder` has `check`; `ServerConfigBuilder` does not.

Proposal: three modules.

- `policy`: profile, narrowing, `PolicySetting`. No wire, no identity.
- `compiled`: a pure function `(policy, identity, trust, limits) -> CompiledClient | CompiledServer`.
  It owns `Offer`, `ServerPlan`, capabilities and requests, with one sub-plan per version:
  `tls12: Option<Plan12>, tls13: Option<Plan13>`, at least one present. Engines take
  `Arc<CompiledClient>` directly. `EngineCommon`, `ClientCommon`, `ServerCommon`, `ClientEngines`,
  `ServerEngines`, `ServerEngine` and the four `conn` configurations go. `supports_tls13` becomes
  `tls13.is_some()`.
- `config`: the public builder. It keeps the request and one `Arc` of what was compiled.

ALPN and name stay outside the compiled part and go with a connection. The server already does that for
ALPN. The client's rule about `h2` needs only a flag from the compiled plan.

### C3. Test hooks change the production types

Outside of test files, `cfg(test)` occurs in `conn/server.rs` 25 times, `conn/client.rs` 16, `opts.rs`
14, `identity.rs` 13, `conn/server12.rs` 13 and `config.rs` 12. That includes ordinary test modules and
imports, but much of it is hooks. The harmful ones change types and control flow of security code:

- `EngineIdentity::leaf` is `AnyPublicKey`, or `Option<AnyPublicKey>` under test, and
  `Identity::leaf_key` returns `&AnyPublicKey` or `Option<&AnyPublicKey>`. `check_own_signature`, which
  keeps a faulty signature from going out, has an early `Ok` under test that the shipped crate does not
  have. The library that the unit tests link is not the one that ships.
- `insists`, in `Identity` and `EngineIdentity`, bypasses scheme negotiation and the check of issuers.
- `unchecked_staples` and `chain_ocsp_responses` in `ServerSettings`; `test_wire_record_limit`,
  `test_signature_algorithms` and `force_no_ems` in the engines.

They all serve one need: a peer that misbehaves. Build that peer in the tests, from the codec, the
transcript and the key schedule, or as a hook on outgoing messages (`pair::run_watched` already sees
flights, but encrypted ones). A `HostilePeer` that owns its messages replaces every hook above, and
production has one shape.

### C4. What was negotiated is stored in six structs

`Observations` (`conn/engine.rs`) → `Snapshot` in `EngineReport` (`connection/engine.rs`) → `Remains`
(`connection/session.rs`) → `HandshakeInfo` → `TlsHandshake` (diagnostics), and `Info` in
straumr-server. Suite, group, retry and peer scheme are in both `Snapshot` and `HandshakeInfo`.
`Connection` repeats them in `negotiated_version`, `negotiated_cipher_suite`,
`negotiated_cipher_suite_name`, `negotiated_group`, `peer_signature_scheme`,
`hello_retry_request_used` and `handshake_info`. Outside of `tls`, sources use `handshake_info` only;
the single accessors are used by tests.

The traits `Observed` and `SessionEngine` have four implementers and about twenty-five methods, most of
which forward. A connection is one of a closed set, so use an enum: `Opening | Client13 | Client12 |
Server13 | Server12 | Over(Remains)`. Move one `Settled` value from the engine into `Remains`. Publicly
offer `Connection::progress() -> &Settled`, whose fields are optional during the handshake, and
`handshake_info()` for the end.

`Connection::client` also stores what belongs to the session beside it: `offer`, `received`, `blocks`,
`signer` and `signer_entropy`. `Connection::explained` uses the first to rewrite an error of the engine
after the fact, by looking at whether a suite was settled. The TLS 1.3 and 1.2 clients know that they
are waiting for the ServerHello and hold the offer; they can return `OfferRefused` themselves.

### C5. Dependency edges

- **Codec to configuration.** `codec/extension.rs` returns `ConfigError` from `alpn_names`,
  `alpn_offer`, `check_staples` and `check_status`, and takes `config::AlpnName` and `plan::Advice`.
  The codec should give sizes or its own overflow error.
- **`shown.rs` and `limits/sizes.rs` to configuration**, for one variant each (A5).
- **`signature_registry` to `tls`.** It uses `tls::ProtocolVersion` and re-exports
  `tls::codec::SignatureScheme`, while `tls` is built on the registry. `SignatureScheme` belongs in the
  registry, and the version it needs is the closed one (A6).
- **`x509` to `tls`.** `x509/ocsp/verify.rs` takes `tls::pki::profile::CaRole`, and `x509/signed.rs` a
  default from `tls::pki::limits`. `CaRole` is a fact about certificates and belongs in `x509`. After
  these moves the order is `x509` and registry, then `pki`, then `tls`, and `pki` can move out of `tls`.
- **Evidence in `config/`.** `CertificateVerifier`, `PeerCertificates`, `CertificateVerification` and
  `PeerRole` are in `config/evidence.rs`. They are made by handshakes and judged by `pki`, and
  configuration only holds a trait object. They belong with `trust.rs` and `refusal.rs`.

### C6. `limits.rs` does four jobs

It holds sizes of the wire format (`RECORD_HEADER_LEN`, `SESSION_ID_BYTES`, `MAX_PLAINTEXT_FRAGMENT`),
bounds on peers, bounds on our own configuration (`MAX_OWN_*`, `MAX_ALPN_BYTES`), and tuning of the
stream drivers and the key log (`scheduling`, `KEY_LOG_*`). `scheduling` is used by `stream/` only and
half of it is compiled only with its features. Its test reads a file of `stream/`. Keeping related
bounds together so that they can be checked at compile time is worth it for the second group. The first
belongs in the codec, `scheduling` in `stream/`, and the key log's two numbers in `keylog`. The few
assertions that relate a driver's budget to an engine's bound can live in `stream/`, which depends on
both.

### C7. `keylog.rs` has three parts

The trait and record views, the writer that batches and bounds, and the opening of private files on
Unix and Windows. The last has nothing to do with TLS and is most of the code. Use `keylog/{mod, writer,
file, file_unix, file_windows}`.

### C8. Test layout

- `tls/tests/` is not the test module of `tls`. It is mounted from `connection/mod.rs` with
  `#[path = "../tests/mod.rs"]`. `tls/tests/pair.rs` is mounted apart from it, by `tls/mod.rs`, and
  `tests/configs.rs` mounts `../config/identity_tests.rs`. Three `#[path]` attributes, and where a file
  lies says nothing about what it can see.
- `conn/tests/` and `tests/` have nine files of the same names: `alerts`, `authentication`,
  `client_auth`, `exporters`, `key_update`, `negotiation`, `retry`, `signing`, `versions`; also
  `records` and `options`. The split follows the wrapper (`Engine` or `Connection`), not the behaviour,
  and several subjects are in both: closure alerts, ALPN, exporters, external signing, suite
  restriction. With one compiled form (C2) and a hostile peer (C3) most engine tests can go through
  `Connection`.
- `configs.rs` (1023 lines) covers building, ALPN negotiation, offer refusal and the lifetime of keys.
- `tests/mod.rs` builds the same self-signed P-256 leaf in five functions, beside `options.rs` with
  another set of fixtures, and `conn/tests/mod.rs` with a third.
- `between(low, high)` on policies is a test-only method for which `versions(&[..])` exists.

---

## D. Bugs, surprises and smells

1. **CRLs beside unchecked trust are ignored without a word.** See A3.
2. **A key log whose writer panics stops for good without an event.** See A11.
3. **Internal faults are reported to the peer as its own.** See B2.
4. **`TlsKeyLogEnabled` is repeated** by `TlsConnector::new` and, on every connection, by a
   straumr-http factory with overrides. See B9.
5. **The documentation of `ALPN_H2` is wrong for clients.** See B1.
6. **`ConnectionCore::reply_required` is always false** (`conn/record13.rs`, outside of my scope). It
   needs `received_close_notify` while the alert policy is still `Unversioned`, but `Unversioned` never
   classifies an alert as `Close`, and the policy never goes back. The right value for TLS 1.3 is
   `false`; say that. The comments on this method there and in the `RecordLayer` trait are those of its
   neighbours.
7. **The two record layers check a write in opposite order** (outside of my scope). TLS 1.2 asks the
   queue and then the key, TLS 1.3 the key and then the queue. A comment in a test of `record12.rs`
   notes it. With both exhausted, a TLS 1.2 caller is told to drain and try again, which then fails
   for good. The key should come first in both.
8. `require_extended_master_secret(false)` is refused by the private profile, which has TLS 1.3 alone,
   where it has no effect. That is harmless, but `request_stapled_crl` for TLS 1.2 alone, also without
   effect, is accepted. Whether a setting without effect is an error has no single rule.
9. `ServerConfig::builder`'s documentation says "asks for no client certificates", while the settings
   that need them can still be set and are refused at `build` (A3).
10. `Session::advance` drops a panicking engine and keeps empty `Remains`. After that
    `is_handshake_complete` is false for a connection that was complete before. It is the safe
    direction, but `Connection::is_handshake_complete` promises that completion "stays true across a
    later failure" only in a comment on the field, and a panic is the exception.

---

## E. What I looked at and would leave

- `ProtocolFault` and its parts: one table from rule to alert, and no way to refuse without a reason.
- `Bound`: maximum and name joined, and sites that only ask.
- `Versions` as a set that is never empty, and `Advice` for a list that may not be sent empty.
- `Demand`, `ClientIdentity`, `VerifiedServer`, `PeerFinished` and `Established`: completion without
  evidence cannot be written. The checks repeated there re-check one answer.
- `ClientPolicy` and `ServerPolicy` as two types over `Requested`. The delegating methods are
  repetitive, but the decision is made once.
- The exhaustive comparison of the planner with a brute-force search in `plan.rs`. It should survive
  C2 unchanged, since it knows only wire numbers.
- `VerifierError::verdict` as the one place where a verifier's `internal_error` becomes "unavailable".
- Calling `could_start_tls` in both `Connection` and the peekers: one function, asked at each entrance.
- The checks around `open_private` on both systems, made on the open handle.

## F. Order of work

A6, A7 and A8 are mechanical and make the rest smaller. A1 is independent and has the best ratio of
gain to size. A2 and A3 change the public API of clients and should land together, with straumr-http and
the connector. C3 and B5 come before C2, so that the compiled form is designed for one shape. C2 then
absorbs B6, B7 and B9. C1 and C4 are one rewrite of `connection/` and follow C2. A4, A5, B2 and B3 are
one rewrite of the errors, and can go in parallel with C2 if `Failure` is agreed first.
