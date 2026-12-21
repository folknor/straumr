# Axes that should be types, from the design hunt

Each entry is a domain fact that travels as a primitive (a string, an integer,
a bool, a bare tuple, a loosely keyed map), or a failure that reaches a caller
only as prose. A type would make the wrong value impossible to build, to swap
or to mint without saying where it came from. These are hunter readings and may
be wrong. Where the loose primitive has already caused a defect, the account
lives in `bugs.md`. Where it lets one decision be made in several places, the
decision lives in `consolidations.md`, and the entry here names only the type.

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

## Shared across crates

## TYP-001 - Host identity: one `ServerName` / `ReferenceName` / `Authority`

Reported by the tls-handshake, tls-session, tls-pki, http-core, http-client, ws
and proxy hunters. It is one axis seen from every layer.

TLS and PKI:
- `reference_name()` normalises (IDNA, IP canonicalisation, trailing-dot
  strip) and returns a `String`. Callers then pass `&str` around:
  `conn/client.rs:3208 reference_name(&self) -> &str`,
  `PeerCertificates.server_name`, `platform_leaf(der, name: &str)`.
  `verify_hostname(cert, host: &str)` re-runs `reference_name` defensively, and
  `dns_name_matches` strips trailing dots again. The Windows driver assumes
  normalisation ("It arrives normalised, so a final dot ... is a mistake",
  `system/decide.rs` `wide`).
- "Is this an IP?" is decided three ways: `reference_name` uses
  `parse::<IpAddr>`, `is_ip_literal` uses `parse || (!contains(':') &&
  looks_like_ip)`, and `verify_hostname` re-parses `name.parse::<IpAddr>()`.
- Session server identity is a `String`, compared with `eq_ignore_ascii_case`
  in two places, with the IP-literal logic in `sni_host_name` (handshake).
- `resolve_server_name` (`connection.rs:2071`) turns `None` into `""` when
  verification is off, and the engines treat `""` as "omit SNI".
  `prepare_client` keeps empty strings unnormalised
  (`other => other.map(String::from)`). It keeps an empty `server_name` as
  `Some("")` when verification is on, and `resolve_server_name` then errors.
  That is correct, but it is decided twice, once per engine build
  (`build_tls13_client`, `Downgrade`).
- `connector.rs` strips `[...]` from IPv6 hosts and passes the literal as a
  server name. Whether `pki::reference_name` accepts that as a reference
  identity, and so whether SNI is suppressed per RFC 6066, is decided outside
  that file. The session hunter asks for a test that an IPv6 literal sends no
  SNI.

HTTP and above:
- `RequestHead::host() -> Option<&str>` returns validated but unparsed text.
  `ws/grammar.rs` re-parses it into `HostPort { Host::{Name,V4,V6}, port }` on
  top of `is_host_value`, and ws policy parses it again (`policy.rs:111, 473`).
  The proxy builds an authority with `format!("{}:{}", host, port)`
  (`proxy/handshake.rs:498`).
- URL host identity in `straumr-http`: `transport.rs:191-196 Target::host`
  trims `[` and `]`; `tls.rs:120` strips the trailing `.` for certificate
  matching only; `socket.rs:130` strips `.` and lowercases;
  `transport::authority` is a third URL slice (host plus port) used for `Host`
  and `:authority`. ws `dial.rs:346` and `:821` trim brackets again, and the
  proxy's `bypass.rs:139-142` has its own bracket and dot handling.
- `straumr-proxy` `Resolver::lookup` fills credentials by `ProxyAddr` using
  exact `Host` equality, so a trailing dot (`p.` versus `p`) yields a
  different `ProxyAddr`. The same goes for the keys of the `Logins` refusal
  table.

Shape proposed: a `ReferenceName` / `ServerName` (`Dns(name) | Ip(IpAddr)`,
plus an explicit "none" where SNI is omitted), mintable only through
normalisation, that `verify_hostname`, the platform verifiers, SNI and session
keys take. It ends the double normalisation and makes the platform verifiers'
assumption a type fact. Sessions and `ResumptionSession::valid` take a proven
name, not `Option<&str>`. In http-core, an `Authority<'a>` (host kind and port)
returned by `RequestHead::authority()` and accepted by
`Request::connect(authority)`. In the HTTP client, an `OriginHost { dns_name |
ip }` built from `Url` once, with `.tls_name()`, `.dial_host()` and
`.authority()`. The proxy normalises the host once in `parse_host`. ws's
numeric-host rule (refuse `127.1`) stays an origin-policy rule in ws, applied
to core's parsed host. The loopback classifier in BUG-016 hangs off this type.
The hostname module move is in `structural.md`.

## TYP-002 - HTTP status as a bare `u16`

Reported by the http-core and ws hunters.

`Response::new(u16)`, `Response::clear(u16)`, `ResponseHeadRef.status`,
`ResponseHead::status() -> u16`, `is_tunnel(Method, u16)`,
`status_allows_body(u16, Method)`, `is_redirect(u16)`,
`has_complete_representation(u16)`, `status_class(u16) -> Option<_>`,
`reason_phrase(u16)` and `HttpError::status() -> Option<u16>`. In ws:
`HandshakeError::NotSwitching(u16)`, `Refusal::status() -> u16`,
`write_refusal(status: u16, ..)` (`policy.rs:647`, which checks 400..=599 at
run time), `verify(status: u16, ..)` and `head::status_line -> u16`.

Validity is checked late and in several places: when written
(`server.rs:1190`), when parsed (`response.rs:113`), and never in the ws
status-line reader (see CON-036). `status_class` returns `Option` only because
the input may be out of range. `straumr-http` converts the same value to
`http::StatusCode` at `session.rs:236` and `:598` with `map_err(|_|
Error::Protocol)`, a third range check. The class predicates are written out as
`(100..200).contains(&status)` at `response.rs:127`, `:369`, `client.rs:1127`,
`server.rs:1190` and `:1210`, `proxy/handshake.rs:361`, `ws/handshake.rs:1424`
and `h2/conn/mod.rs:1775`.

Shape proposed: `Status(NonZeroU16)` in core, constructed only for 100..=599,
with `class()`, `is_informational()`, `allows_body(Method)`,
`hands_off(Method)` (today's `is_tunnel`), `is_redirect()`, `reason()`, and the
`status::*` constants as `Status` values. Two narrower types follow:
`FinalStatus`, which `Response` takes, excludes 1xx except 101, making the
`server.rs:1190` check a constructor rule; and `InterimStatus` (102..=199),
which `send_interim` takes. `Response::new` then cannot hold a bad status, so
the "first error sticks" builder path is no longer needed for it. In ws, a
`RefusalStatus` (400..=599) for `write_refusal`. Unless `straumr-http` keeps
`http::StatusCode` as its public type, it takes `Status` from core; if it does
keep it, the conversion is one `From` impl in one place (see the vocabulary
entry in `structural.md`).

## TYP-003 - The method as a string at consumer edges

Reported by the http-core, server and http-client hunters.

- `ws::ServerHandshake::from_request(method: &str, ...)` compares `method !=
  "GET"`.
- Core `Request` stores both `method: Cow<str>` and `method_kind: Method`, two
  representations kept in step.
- `straumr-server/src/router.rs:15` stores `method: String`, and matching
  compares `route.method == "GET"` and `request.method_str() == "HEAD"`
  (`router.rs:160-165`), although `Method` and `MethodSet` exist and are
  re-exported (`lib.rs:44-45`). `Allow` is built from a `BTreeSet<&str>`.
- h2 `RequestParts` is `&str` for method, authority and path
  (`h2/conn/mod.rs:2454`). `send_request_sensitive` then validates the method
  as a token with its own inline `token` closure (`2312-2334`), a third copy of
  the tchar table next to `fields::is_tchar` and http-core's grammar.
- `straumr-http` uses `http::Method`, and core uses `Method`.

Shape proposed: `Method` carries an `Extension(Token)` arm and becomes the only
representation, with the string derived from it. The router table becomes
`Method -> value` per pattern, and `Allow` a `MethodSet` rendering (see
BUG-022). h2 takes a `Method`/`Authority`/`OriginForm` triple from http-core.

## TYP-004 - Cipher suite as `u16`, with `0` meaning unknown

Reported by both the tls-session and tls-handshake hunters.

`Config::cipher_suites: Option<Vec<u16>>`, `ConfigBuilder::cipher_suites(&[u16])`,
`ClientConfig::cipher_suites`, `Connection::negotiated_cipher_suite() ->
Option<u16>`, `CommonOpts::cipher_suites: Option<&[u16]>`,
`StoredSession::cipher_suite` (`client.rs:521`) and
`StoredSession12::cipher_suite`, where `0` means unknown.
`restriction_allows_tls13/12` compare `l.contains(&s.suite.0)` on raw
integers. Internally there is already `codec::CipherSuite(u16)` plus
`SuiteParams` and `SuiteParams12`, and the public API throws all of that away.
`StoredSession::cipher_suite` and `cipher_suite_hash` are two fields for one
fact.

A typo'd suite is caught only by the run-time `NoUsableCipherSuites` check, and
only when every entry is wrong: `[0x1301, 0x1031]` silently drops the typo.

Shape proposed: a public `CipherSuite` enum, the way `NamedGroup` already works
(`ALL`, `name()`, `from_codepoint()`, `version()`), backed by the one registry
in CON-008. Sessions store a `SuiteParams` id and derive the hash, and the `0`
sentinel becomes `Option`.

## TYP-005 - Signature schemes and registry ids as `u16` and `&str`

Reported by the tls-session, tls-crypto-asym and tls-pki hunters.

- Signer API: `SignatureRequest::scheme: u16`, `HandshakeSigner::schemes() ->
  Vec<u16>`, `start_sign(scheme: u16, ..)`, `SigningKey::External { schemes:
  Vec<u16> }`, `Connection::peer_signature_scheme() -> Option<u16>`, and
  `pending_signature() -> Option<(u16, Vec<u8>)>` on every engine adaptor.
  `codec::SignatureScheme` exists, and `config.rs:1423` and `signer.rs:331`
  re-wrap the raw value.
- Registry: `SignatureAlgorithm::tls_schemes() -> &'static [u16]` and `id() ->
  &'static str`, the literals `&[0x0403]` and so on in
  `ec/registry.rs:316-390` and `rsa/registry.rs:315-430`, and
  `find_by_tls_scheme(0x0403)`. `tls/crypto/sign.rs:54` already uses
  `SignatureScheme::ECDSA_SECP256R1_SHA256`.
- Policy: `SignaturePolicy::modern()` lists ids as string literals,
  `permits_certificate` special-cases `algo.id() == "rsa-pkcs1-sha512"`,
  `advertises` special-cases scheme `0x0601` and the same string, and
  `algo_eq` compares the strings.

A typo in an id string, in `modern()` or anywhere else, surfaces only as a
`None` from `find_by_id` at run time, and the loop silently skips the
algorithm.

Shape proposed: the registry returns `SignatureScheme`. Ids become a closed
`enum SigAlgId` (or one associated const per registry ZST). `modern()` lists
variants, and `permit(&str)` stays only as the config-string entry point. A
typed scheme plus `key.can_sign(scheme)` makes BUG-011's refusal local and
typed.

## TYP-006 - Hash identity spelled three ways, so a registry entry can pair the wrong hashes

Reported by the tls-crypto-asym hunter, with the run-time half from the
tls-crypto-sym hunter.

- The registry macros take `$digest:ty` and `$pss_hash:expr` as independent
  arguments (`rsa/registry.rs:227-299`, `rsa_pss_entry!`). Nothing stops
  `Sha384` being paired with `PssHash::Sha256`, in which case the entry hashes
  with one digest and checks the salt length and key restriction against
  another.
- `verify_pss_with_params` (`rsa/registry.rs:174-199`) maps the run-time enum
  `PssHash` back to a generic type with a hand `match`.
- `PssHash::output_len` (`x509/pubkey.rs:46`) restates `Digest::OUTPUT_LEN` as
  the literals 32, 48 and 64.
- `Pkcs1Digest::DIGEST_INFO_PREFIX` (`rsa/digest_info.rs`) hard-codes DER bytes
  containing the same SHA-2 OIDs that `x509::oid` holds.
- On the TLS side, `HashAlg` is re-matched at every HMAC site (CON-033).

Shape proposed: a `HashId` enum in `hash/` plus `trait HashAlg: Digest { const
ID: HashId; }`. `output_len`, the OID and the DigestInfo prefix derive from
`ID`, with the prefix built in a `const fn` from the OID. The macros take only
`$digest:ty`, and `$pss_hash` becomes `<$digest as HashAlg>::ID`. One
run-time-to-generic dispatch (`with_hash!(id, |D| ...)`) replaces each
hand-written `match`. The sym hunter's `DynHash` run-time enum is the same
owner.

---

## TLS

## TYP-007 - Certificate type as `u8`, with `[0]` meaning "X.509 only"

Reported by both the tls-handshake and tls-session hunters.

`negotiated_server_cert_type: u8` and `negotiated_client_cert_type: u8`
(client and server), the preference lists `Vec<u8>`, the public getters
returning `u8`, and the literal `0u8` at `client.rs:362`.
`Config::server_cert_type_preference` and `client_cert_type_preference` are
`Vec<u8>` defaulting to `vec![0u8]`. "X.509 only" is decided by comparing to the
literal `[0]` in `prepare_client` (`connection.rs:282, :290`) and
`Config::validate` (`config.rs:817`). The `codec::cert_type::{X509,
RAW_PUBLIC_KEY}` consts are redeclared locally in `peer_raw_public_key` and
`own_raw_public_key` (`connection.rs:1965, :1979`).

The builders map an empty list to the default in four places
(`with_server_cert_type_preference` and `with_client_cert_type_preference` in
`client.rs:383/400`, `client12.rs:230+` and `server.rs:531/543`). They agree
today. Any other byte (1 = OpenPGP, 7, 255) is accepted into the config, and
nothing types it out.

Shape proposed: `enum CertType { X509, RawPublicKey }` and a
`CertTypePreference` that cannot be empty and has `is_x509_only()`, which is
then the single answer to CON-010.

## TYP-008 - Authentication modes read as booleans

Reported by both the tls-handshake and tls-session hunters.

- `ServerAuth` is read as four ad hoc projections: `opts.rs:173
  verify_certificates = matches!(server_auth, Builtin)`, `connection.rs:2061
  verifies(cfg) = !matches!(server_auth, Dangerous)`, `connection.rs:310
  verified = matches!(server_auth, Builtin)`, and `connection.rs:293
  own_verifier = ... || matches!(server_auth, Platform(_))`. Two of them share
  the name "verify" and treat `Platform` in opposite ways. `connector.rs` has a
  parallel `Trust { Mozilla, Roots, Platform, Dangerous }` enum that re-encodes
  the same axis plus a root source.
- `verify_certificates: bool` is stored on sessions and compared with `==`
  (`client.rs:1291`, `client12.rs:441`).
- `check_raw_public_key(verify, allowlist, spki)` takes the raw-key allowlist
  as `&[Vec<u8>]` next to a verify `bool`, and the server passes `true`
  literally.
- `run_certificate_verifier` takes `verified: bool, peer_is_server: bool` side
  by side, so they can be swapped silently.

Shapes proposed: `ServerAuth::{checks_chain_builtin, requires_name,
runs_own_verifier}` methods with the free functions deleted, and the connector's
`Trust` holding a `ServerAuth` plus a root choice. An `Authenticated` /
`Unverified` enum on sessions, so a session minted unverified carries that in
its type. `RawKeyTrust::{Pinned(set), RefuseAll, AcceptUnverified}`. `PeerRole`
and `ChainStatus` enums for the verifier.

## TYP-009 - Handshake phase flags that describe one state machine each

Reported by the tls-handshake hunter.

- Client 0-RTT: `early_data_offered`, `early_data_was_offered`,
  `early_data_accepted`, `cets` and `early_data_suite`.
- Server 0-RTT: the question "is this ApplicationData record early data?" is
  spread over four flags in two structs, set at different sites.
  `ConnectionCore::early_data_routing` (`common.rs:189`) decides where the
  bytes land. `ServerConnection::early_data_remaining` (`server.rs:996`)
  together with `state` decides whether the record is allowed and debits the
  budget (`server.rs:1574-1604`). `early_data_accepted` and
  `deferred_chts.is_some()` decide whether EndOfEarlyData is due
  (`server.rs:1666`). `skip_early_data` in the core decides the reject path. No
  disagreement was found.
- PSK: `psk_accepted`, `psk_mode`, `external_psk_identity` and the server's
  `psk_used` form one outcome.
- HRR: `hrr_processed`, `hrr_selected_group` and `hrr_selected_suite`.
- Close: `received_close_notify`, `handshake_completed` and `State::Closed`.
  The 1.2 side already notes "state alone cannot tell a graceful shutdown from a
  failure" (`record12.rs:80`), and both 1.3 engines say the same.

Shapes proposed: an `EarlyData` enum on the client. On the server, an
`EarlyDataPhase` enum owned by the core (`None`, `Accepted { remaining, chts }`,
`Skipping { budget }`, `Ended`), from which routing, budget and the
EndOfEarlyData expectation all follow. `enum PskOutcome { None, Resumed { mode
}, External { identity, mode } }`. `Option<HrrSelection>`. `Closed` carrying
`CloseReason { Graceful, Failed, PeerAlert(d) }` plus `was_connected: bool`.

## TYP-010 - The `Connection` lifecycle as three latches

Reported by the tls-session hunter.

Three latches answer "is the connection dead?". `Connection::aborted` doubles
as the feed-in-progress failure latch (set to `true` before feeding and reset
after). Each engine has its closed state, read through `handshake_failed`. And
`TlsStream::failed`. `export_established` checks `aborted` and `active_sign`,
while the engines check their own state. `abort_with_alert` returns early on
`aborted` even when the abort came from a failed feed. That is right, but only
because the two meanings share one bool.

Shape proposed: a `Lifecycle` enum on `Connection` (`Handshaking | Established
| Closing | Failed(Error) | Aborted`), with the driver reading it rather than
keeping its own `failed`.

## TYP-011 - Alert level as magic bytes; `AlertDescription` as a closed enum with `Unknown(n)` consts

Reported by the tls-handshake and tls-session hunters.

Alerts are `[u8; 2]` with level magic numbers (see CON-005).
`AlertDescription` is a closed enum, so `UNKNOWN_CA`, `ACCESS_DENIED`,
`CERTIFICATE_REVOKED` and `INAPPROPRIATE_FALLBACK` are `Unknown(n)` consts.
`Platform::check` compares `alert == UNKNOWN_CA`, which works only because
`from_u8(48)` happens to produce `Unknown(48)`. If someone later adds a real
`UnknownCa` variant, `from_u8` starts returning it, and every comparison against
the `Unknown(48)` const silently stops matching.

Shape proposed: an `AlertLevel` enum. Make `AlertDescription`
`#[non_exhaustive]` and give these real variants now, pre-1.0.

## TYP-012 - Record size limit, ticket lifetime and early-data size as bare integers

Reported by both the tls-handshake and tls-session hunters.

- `record_size_limit: Option<u16>`. The only validation is the doc comment
  "Must be in 64..=2^14+1" on `with_record_size_limit` (`client.rs:453`). The
  session hunter found no check between `ConfigBuilder::record_size_limit` and
  the engines, although RFC 8449 says values below 64 are illegal.
- What the limit means per version also has two owners:
  `common.rs:553 outbound_fragment_cap` (limit − 1, clamped) and
  `record12.rs:363 record_fragment_cap` (min). The inbound checks are at
  `common.rs:759` (ciphertext − tag) and `record12.rs:240` (plaintext). The
  versions really do differ (RFC 8449 §4), but the raw `Option<u16>` carries no
  version, so swapping the helpers type-checks.
- `ticket_lifetime: u32` is range-checked in `validate` against
  `1..=TICKET_LIFETIME_MAX`.
- `max_early_data_size: u32` uses `0` to mean "off".

Shapes proposed: `RecordSizeLimit(u16)`, validated to `64..=2^14+1` at
construction, with `fn send_cap(self, v)` and `fn accepts_inbound(self, v,
len)`. `TicketLifetime(NonZeroU32 ≤ 7d)`. `Option<NonZeroU32>` for early data.

## TYP-013 - The TLS 1.2 master secret copied out by value

Reported by the tls-handshake hunter.

`Session12::keyed()` and `master()` return `[u8; 48]` copies "for the caller to
wipe" (`record12.rs:413-427`), and `StoredSession12.master_secret` is a `pub
[u8; 48]`. Manual wiping at every copy site is fragile. Shape proposed: a
`MasterSecret` newtype that zeroizes on drop and is lent by reference. The
secret-container entry in `structural.md` is the wider version.

## TYP-014 - PSK kind as a label slice plus a bool

Reported by the tls-handshake hunter.

`OfferedPsk` (`client.rs:847`) carries the binder label as `&'static [u8]` and
the external flag as a `bool`. Shape proposed: `enum PskKind { Resumption,
External(ExternalLabel) }`, which also fixes `obfuscated_ticket_age = 0`.

## TYP-015 - TLS negotiation and config failures without a typed outcome

Reported by the tls-handshake and tls-session hunters.

- `select_offered_groups` fails with `Error::HandshakeFailure`, while the
  analogous `select_offered_suites` fails with
  `ConfigError::NoUsableCipherSuites`. A machine caller can branch on the
  second but not the first. Shape: `ConfigError::NoUsableGroups`.
- `ServerConnectionAuto::try_resolve` turns any 1.2 config error into
  `HandshakeFailure`, while a 1.3 config error propagates as itself. That is two
  asymmetric outcomes for the same situation.
- `Ch1Immutable` uses `ExtensionType(21)` (padding) as a magic number
  (`server.rs:803`). Shape: a named constant.
- `Error::PeerMisbehaved` is documented as "a signature failed to verify", but
  `limits.rs` says the KeyUpdate flood guard fails with it, and every alert
  table maps it to `illegal_parameter`. So a flood reports as a bad signature.
  The session hunter wants the meaning (or the variant) split.

## TYP-016 - TLS stream failures reach callers only as prose

Reported by the tls-session hunter.

- `stream.rs:93`: "too much TLS traffic without data" (the quiet-bytes bound)
  is `io::Error(InvalidData, &str)`, with no `tls::Error` variant.
- `stream.rs:104`: "TLS EOF without close_notify" is `io::Error(UnexpectedEof,
  &str)`. A truncation is a security-relevant outcome (the
  `received_close_notify` doc says callers must treat it as a truncation
  attack), so an HTTP layer has to string-match or rely on the kind.
- `stream.rs:139`: "TLS output is still queued" uses `io::Error::other`.
- `asynchronous.rs:197`: "TLS signer needs an external readiness driver" is
  `Unsupported`.
- `connector.rs:93`: "enable webpki-roots or provide explicit trust".
- Every engine error goes through `invalid(e)` as `InvalidData`. It can be
  downcast, but nothing says so, and the poisoned path (`check()`,
  `stream.rs:147`) returns a bare `BrokenPipe` that has lost the original
  error, so a caller who missed the first error never learns why.
- In `straumr-http`, TLS certificate failures arrive as `io::Error` from
  `TlsPolicy::connect`, are wrapped as `ErrorKind::OriginTls`, and are told
  apart only by downcasting the source chain (`tls::is_certificate_error`). The
  http-client hunter wants `OriginTls { certificate:
  Option<AlertDescription> }` or similar.

Shape proposed: one `StreamError`, or new `tls::Error` variants (`QuietLimit`,
`Truncated`, `OutputQueued`, `SignerNeedsReactor`) wrapped in `io::Error`. Keep
the first error in the poison latch (`failed: Option<Error>`) and replay it.

## TYP-017 - Two public progress enums for one question

Reported by the tls-session hunter.

`HandshakeStatus { Complete, WantRead, WantWrite }` and `Step { WantRead,
WantWrite, WantSigner, Complete }` are both public, and `drive()` is
implemented by calling `handshake()`. `HandshakeStatus::WantRead` carries a doc
warning that it may really mean "a signature is pending", which is exactly the
ambiguity `Step` fixes. Shape proposed: drop `HandshakeStatus`, pre-1.0, and
keep `Step`.

## TYP-018 - The peer certificate chain as `&[Vec<u8>]`

Reported by the tls-session hunter.

`peer_certificates() -> &[Vec<u8>]`, `Evidence::chain: Vec<Vec<u8>>`,
`PeerCertificates::chain` and `Identity::cert_chain`. Nothing distinguishes
"leaf first, as received", "verified path" and "our own chain". Shape proposed,
as the smallest step: a `CertChain` / `CertificateDer` newtype with a leaf
accessor and no empty chain, owned by pki.

---

## PKI

## TYP-019 - keyUsage as `Option<u16>`

Reported by the tls-pki hunter, rated high.

`Certificate::key_usage() -> Result<Option<u16>>` (`x509/cert.rs:1311`),
`TrustAnchor::key_usage: Option<u16>` (`tls/pki/store.rs`),
`LeafIssuer::key_usage: Option<u16>` (`verify.rs:56`), and the
`check_revocation(.., issuer_key_usage: Option<u16>, ..)` parameter.
`KeyUsageBits(pub u16)` exists (`x509/extension.rs:94`), but no parser returns
it, so consumers write `mask & KeyUsageBits::X.0 == 0` by hand at about ten
sites in `verify.rs`, `search.rs`, `store.rs`, `x509/ocsp.rs` and
`system/mod.rs`. The bit layout is confusing: the store doc says "wire order,
bit 0 = MSB", yet `DECIPHER_ONLY = 0x8000` sits in the high byte while bits 0-7
sit in the low byte. A bare `u16` makes a caller-built mask easy to get wrong.

Shape proposed: a tri-state `KeyUsage::{Absent, Present(bits)}` with
`permits(KeyUsageBit) -> bool`. It keeps absent and present-but-empty distinct,
and encodes the RFC rule "absent means everything" once, instead of at every
`is_some_and` / `is_none_or` site.

## TYP-020 - basicConstraints as `Option<(bool, Option<u32>)>`

Reported by the tls-pki hunter, rated high.

`x509/cert.rs:1041`. Consumers write `.is_some_and(|(ca, _)| ca)`, `bc.0`,
`bc.1` and `Some((true, _))` (`x509/ocsp.rs:687`). `TrustAnchor::is_ca:
Option<bool>` is a tri-state meaning "legacy pre-v3, no BC" / CA / not CA, and
the meaning lives only in `anchor_ca`'s comment.

Shape proposed: `enum CaStatus { EndEntity, Ca { path_len: Option<u32> },
LegacyUnstated }`, produced once with the version taken into account.
`anchor_may_issue`, `check_leaf_profile`, `Search::candidate`,
`enforce_constraints` and `Extra::parse` match on it (see CON-014).

## TYP-021 - OIDs as `Vec<u64>`, and extension criticality as a discarded tuple bool

Reported by the tls-pki hunter.

`extended_key_usages() -> Vec<Vec<u64>>`, `TrustAnchor::extended_key_usages:
Vec<Vec<u64>>`, and `policy.rs`'s `type Oid = Vec<u64>` (a local alias, not a
type). `certificate_policies() -> Option<(Vec<Vec<u64>>, bool)>`,
`policy_mappings() -> Option<(Vec<(Vec<u64>, Vec<u64>)>, bool)>`,
`policy_constraints() -> Option<(Option<u32>, Option<u32>, bool)>` and
`inhibit_any_policy() -> Option<(u32, bool)>`, where the trailing `bool` is
criticality and every consumer discards it with `_crit`. An EKU set and a
policy set are different domains that share one primitive, so a policy OID can
be checked against an EKU set without complaint. In `der/`, `Reader::read_oid`
returns body bytes, `parse_oid` allocates a `Vec<u64>`, and every comparison is
against `&[u64]` consts.

Shape proposed: `ExtendedKeyUsage { Absent, Present(Vec<KeyPurpose>) }` with
`permits(purpose, any_eku_ok)`, and a separate `PolicyOid`. Use a borrowed or
interned `ObjectIdentifier`, or compare encoded OID bytes against `const`
encoded bodies, which removes the per-call allocation and the arc-vector type
at once.

## TYP-022 - "No time" travels as `Option<&Time>`; `Time` can be undatable

Reported by the tls-pki hunter, rated high.

`now: Option<&Time>` is threaded through `Search::time`, `check_revocation`,
`check_stapled_ocsp_for_issuer` and `OcspCheckOptions::with_time`. `None`
silently skips validity, CRL currency, OCSP freshness and responder validity.
Comments say `None` is "test only" or "verify_certificates = false". The public
x509 API `OcspResponse::check_for_cert(.., now: Option<&Time>)` exposes it to
every caller.

`Time` itself carries a possibly unparsable body: `components() -> Option`,
`to_unix()` coerces garbage to 0, and `to_unix_checked` does not.

Shape proposed: `enum CheckTime { At(Time), Unchecked(Reason) }`, or require
`&Time` on the live path and give tests their own constructor. A `Time` that
cannot be dated should not be constructible past the parser, which removes the
`to_unix_checked().ok_or(Malformed)` dance in `x509/ocsp.rs:726-737`.

## TYP-023 - Serial numbers as `&[u8]`

Reported by the tls-pki hunter.

`serial_bytes()`, `CrlEntry::serial` and the OCSP `r.serial` are raw slices.
Equality is "magnitude after stripping one sign-pad zero", implemented twice
(`strip_leading_sign_zero` in `x509/crl.rs:799` and `x509/ocsp.rs:1042`). The
"serial must be positive" rule is a third, separate byte test in `search.rs:105`
(`== [0]`). Shape proposed: a `SerialNumber` with `Eq` and `is_positive()` that
owns all three.

## TYP-024 - Name-constraint subtrees, GeneralName tags and attribute tuples

Reported by the tls-pki hunter.

`NameSubtrees.ip` is a `Vec<(Vec<u8>, Vec<u8>)>` (address, mask). The DNS,
email and URI entries are `String`s whose leading-dot meaning is re-derived in
`dns_in_subtree` and `host_in_subtree`, and the two re-derive it differently: a
dNSName "example.com" covers subdomains, a host-form "example.com" does not.
That is correct per RFC, but only the function you happen to call encodes it.
GeneralName context tags travel as raw `u8` (`*tag == 0x81` at `verify.rs:735`;
`0x81 | 0x82 | 0x86 | 0x87 | 0xa4` at `x509/cert.rs:488`), with
`subject_alt_name_forms()` and `unsupported_forms()` as `u16` bitmasks. `type
Atv<'a> = (&[u8], u8, &[u8])` (`verify.rs:1136`) is a bare tuple accessed as
`.0 .1 .2`.

Shape proposed: typed `DnsSubtree` and `HostSubtree` so the difference cannot be
missed, a `GeneralNameForm` enum plus an `EnumSet`, and a named attribute
struct.

## TYP-025 - Distrust identities as `(u8, &[u8; 32])`

Reported by the tls-pki hunter.

`RootCertStore::distrust_identities` yields tag `0` for a key and `1` for a
certificate, and session-ticket binding hashes the tag (CON-001). Shape
proposed: `DistrustEntry::{Spki, Cert}` with a stable `tag()` owned beside it.

## TYP-026 - Verifier refusals collapse to `BadCertificate`; OCSP outcomes to `Malformed`

Reported by the tls-pki hunter, rated high.

- Nearly every verifier refusal is `tls::Error::BadCertificate`: a CA lacking
  BC, missing keyCertSign, EKU mismatch, pathLen exceeded, a name-constraint
  violation, a distrusted key, CRL undetermined, a policy failure, serial zero,
  an unsupported critical extension. `search.rs::rejection` then collapses it
  into `CertificateRejection::Invalid`. An operator cannot tell "your
  intermediate lacks serverAuth" from "distrusted key", and a machine caller
  cannot branch on it. Around 60 `map_err(|_| Error::BadCertificate)` sites in
  `verify.rs` alone.
- `remember()` (`search.rs:348`) ranks failures by comparing `Error` variants
  (UnknownIssuer < BadCertificate < Expired < Revoked). That ranking is a
  domain decision, and it is expressible only because the errors are coarse.
- `blame_self_signed` (`search.rs:184`) can rewrite `BadCertificate` from any
  failure into `SelfSignedCertificate` when the leaf happens to be
  self-signed: a classification heuristic over a catch-all.
- The `rejected` list in `Search::verify` keeps a refused intermediate's
  subject only if a lenient `from_der` succeeds. Its error then becomes the
  reported failure for any child naming that subject, which is diagnostic only.
- `check_signature_policy` returns `straumr_diagnostics::CrlRejection` even
  when it gates certificate signatures (`verify.rs:494`): a CRL-diagnostic type
  doing duty as a general policy verdict. The certificate path then erases it
  with `map_err(|_| BadCertificate)`.
- x509 OCSP returns `Error::Malformed` for "stale staple", "future
  thisUpdate", "no row for leaf" and "max-age exceeded", and
  `Error::Verification` for a nonce mismatch, responder EKU or responder
  validity (`x509/ocsp.rs:596-598` says so). The TLS layer folds it all into
  `OcspResponseInvalid`, so an application using the public `OcspResponse` API
  cannot tell "stale, refetch" from "forged".
- `CrlStore::add_der` and `RootCertStore::add_der` report `x509::Error`, so a
  root refused for malformed nameConstraints and one refused for an
  unrecognised critical extension both read as `Verification` / `Malformed`.
- macOS maps `CFErrorGetCode` integers inline (`system/macos.rs:205-210`,
  `-67818 | -67819`, and so on), while Windows has a named `code` table and
  `decide::alert`. The macOS table is untested magic numbers.

Shape proposed: an internal `PathError` enum (`NotCa`, `KeyUsage(KeyUsageBit)`,
`Purpose`, `PathLen`, `NameConstraint(form)`, `Distrusted`,
`RevocationUndetermined`, `Policy`, `UnsupportedCritical(oid)`, `Expired`,
`Revoked`, `UnknownIssuer`, `Limit(kind)`) with `PathError::severity()`, mapped
to the alert and the public `Error` at one boundary. Diagnostics get the precise
cause, and the self-signed heuristic goes away. A typed OCSP outcome that
separates stale from forged. The macOS table under named constants (see the
`system/` entry in `structural.md`).

---

## Crypto primitives

## TYP-027 - An ECDSA signature does not know its curve

Reported by the tls-crypto-asym hunter.

`BoxedEcdsaSignature` (`ec/boxed.rs:64`) holds bare `r, s`, and every encoder
takes the curve again: `to_der(curve)`, `to_bytes(curve)`, `r_bytes(curve)`,
`s_bytes(curve)`. There are two parsers, `from_der` and `from_der_for_curve`.
The doc on `enc_len` (`ec/boxed.rs:28-36`) says outright that a signature
"parsed for one curve and re-encoded for a narrower one" is a real state, and
the encoders widen to stay total.

Shape proposed: bind the curve at parse or sign time (`Signature { curve, r, s
}`, with `r, s < n` proven at construction). That removes the widening hack, the
second parser, and the `in_range` re-checks in both verify paths
(`ec/boxed.rs:478` and `:497`).

## TYP-028 - Key agreement: ECDH borrows the ECDSA key type, and shared secrets are bare buffers

Reported by the tls-crypto-asym hunter.

- `BoxedEcdhPrivateKey::diffie_hellman(&self, peer: &BoxedEcdsaPublicKey) ->
  Result<Vec<u8>, _>` (`ec/boxed.rs:1152`). The peer key's type says "ECDSA".
  The returned secret is a plain `Vec<u8>` and is not zeroized: the generic path
  at `:1170` returns `x.to_be_bytes(..)` straight out, and the P-256 path wipes
  its stack copy but returns `out.to_vec()` unwrapped.
- `X25519PrivateKey::public_key() -> [u8; 32]` and `diffie_hellman(&self, peer:
  &[u8; 32])` (`ec/x25519.rs:243-263`) bypass the `X25519PublicKey` newtype
  defined twenty lines below. The free function `x25519(scalar: &[u8;32], point:
  &[u8;32])` (`:55`) lets the two arguments be swapped with no type error.
- ML-KEM returns `[u8; SHARED_SECRET_BYTES]`.
- `BoxedEcdhPrivateKey::diffie_hellman` compares `peer.curve != self.curve` at
  run time.

Shape proposed: one zeroizing `SharedSecret` that all three key agreements
return, so the hybrid key-share combiner takes a single input type. An
`EcPublicKey` point type used by both ECDSA and ECDH. `X25519PublicKey` in the
signatures. The `EcKey::P256(..)` split from the `CurveArith` entry in
`structural.md` would make the curve check a compile-time one.

## TYP-029 - ML-KEM parameter sets as loose const generics and literals

Reported by the tls-crypto-asym hunter.

`kem::keygen::<3, 2>`, `kem::encaps::<3, 2, 2, 10, 4>`, `kem::decaps::<3, 2, 2,
10, 4>`, `kem::ct_bytes(3, 10, 4)` and `kem::ek_bytes(3)`
(`mlkem/mod.rs:47-51, 122, 145, 261`). `384 * 3` appears as a literal three
times (`:124, :132, :173`). `const POLYBYTES_LOCAL: usize = 384` at `:290`
shadows `indcpa::POLYBYTES`. `kem.rs:28 MAX_CT_BYTES = 1568` is ML-KEM-1024's
size, kept for a parameter set that does not exist. Five positional `usize`
generics invite transposing `ETA1`/`ETA2` or `DU`/`DV`.

Shape proposed: `trait ParamSet { const K, ETA1, ETA2, DU, DV; }` with `struct
MlKem768;`. The sizes become associated consts, `kem` and `indcpa` take `<P:
ParamSet>`, and the 384-byte offsets come from `P`.

## TYP-030 - Key-policy rejections flatten to `Malformed`

Reported by the tls-crypto-asym hunter.

The EC registry maps every `ec::Error` to `x509::Error::Malformed` or
`Verification` (`ec/registry.rs:70, 125-127, 171-173`), so "point not on curve"
(`InvalidInput`) and "bad encoding" (`Malformed`) become the same thing. The RSA
parsers return `der::Error::Malformed` for key-policy rejections
(`rsa/boxed.rs:1686-1687`, `rsa/encoding.rs:110-134`), while the checked
constructor returns `rsa::Error::InvalidLength` / `InvalidKey` for the same
verdicts. A caller cannot tell "a 20000-bit modulus was refused by policy" from
"the DER was truncated", which matters for the "key too large or too small"
diagnostics that `RsaPolicy` exists to produce.

Shape proposed: a `KeyRejected { reason: KeyRejectReason }` (`ModulusBits {
bits, policy }`, `Exponent`, `EvenModulus`, `NotOnCurve`, ...) carried through
`x509::Error` unchanged.

## TYP-031 - The single-variant `BoxedCurve` makes impossible states look possible

Reported by the tls-crypto-asym hunter.

`BoxedCurve(Repr::Named(CurveId))` (`ec/boxed_curve.rs:13-18`) has exactly one
variant, yet:
- `id()` returns `Option<CurveId>`;
- every key exposes both `curve()` (`.expect("only named curves are
  supported")`) and `named_curve() -> Option<CurveId>`
  (`ec/boxed.rs:454-461, 564-571`);
- `cofactor_is_one()` is always `true`, `accepts_point()` ignores its
  arguments and returns `true`, and `x_mod_n` has a dead long-division branch;
- callers handle the phantom `None` (for example `tls/pki/verify.rs:120-124`
  maps it to `0` bits).

The doc comments describe custom curves with cofactors, a subgroup check and a
`from_params` that do not exist (see `docs-drift.md`).

Shape proposed: delete `BoxedCurve`. Keys hold `CurveId`, and explicit-parameter
parsing becomes `CurveId::from_ec_parameters_der`, which already returns only a
named curve via `match_named`.

## TYP-032 - Secret versus public exponent is chosen by method name

Reported by the tls-crypto-asym hunter, as lower priority.

`MontModulus::pow_public` versus `pow`, and `BoxedMontModulus`'s
`pow_public*` versus the constant-time `pow*`: the caller picks the timing
class by which method it calls. The hunter found no misuse. Shape proposed: a
`Public<T>` / `Secret<T>` wrapper on the exponent argument, so a wrong choice
is a compile error.

## TYP-033 - EC key generation loops forever on a stuck RNG

Reported by the tls-crypto-asym hunter.

`BoxedEcdsaPrivateKey::generate` and `BoxedEcdhPrivateKey::generate` loop
forever on a stuck RNG. This is documented, and the hunter finds it acceptable.
Shape proposed: a `try_generate` that bounds the retries (with P(reject) < 1/2
per draw, 128 draws is a 2^-128 false failure) and returns `RngError`, turning a
hang into a typed failure.

## TYP-034 - The AES key schedule as `(&[u8], usize)`

Reported by the tls-crypto-sym hunter.

`BlockCipher::hw_aes_schedule(&self) -> Option<(&[u8], usize)>`
(`cipher/mod.rs:84`) passes round keys and the round count as a bare tuple, so
"is this a valid AES schedule" is re-answered at every consumer:
`aes/mod.rs:62,75,88,104` (`assert!(matches!(NR, 10|14) && rk.len() >=
16*(NR+1))` in each of four dispatch helpers), `gcm.rs:62 fused_schedule_ok`,
`wide_x86.rs:1293 check::<NR>`, the `debug_assert!`s at
`wide_x86.rs:647,752,859,1150`, `wide_x86.rs:1402-1406` (`match nr { 10 | 14 |
_ => panic }`), and `aes_arm.rs:40`.

Shape proposed: since stable const generics cannot express `16*(NR+1)`
directly, two concrete types, `Schedule128([u8;176])` and
`Schedule256([u8;240])`, behind a sealed `trait AesSchedule { const NR: usize;
fn bytes(&self) -> &[u8; ...] }`. Every assert above becomes unconstructible,
and the run-time `nr: usize` in `gcm_crypt` goes away. This is part of the
concrete-AES-modes rewrite in `structural.md`.

## TYP-035 - GCM state as `ghash_hw: bool` + `tier: Option<Tier>` + a zeroed `hpow`

Reported by the tls-crypto-sym hunter.

On x86_64, `Gcm` stores `ghash_hw` and `tier` (`gcm.rs:93,104`), and `ghash_hw
== tier.is_some()` always holds (`gcm.rs:128`). `hpow` is all zeros when
hardware is absent. `ghash_bulk` still has a `None` arm for an impossible state
(`gcm.rs:166`). Shape proposed: `enum Ghash { Soft { h: u128 }, Clmul { tier:
Tier, htab: HTable } }`, with the aarch64 variant carrying its own table. The
hunter likens it to the typestate move in `ed029df`.

## TYP-036 - AEAD nonce, tag and key

Reported by the tls-crypto-sym hunter.

- Nonce: `Gcm::encrypt` takes `nonce: &[u8]` of any length and runs the
  GHASH-derived `J0` path for anything that is not 12 bytes
  (`gcm.rs:194-210`). ChaCha20-Poly1305 takes `&[u8; 12]`. Every production
  caller passes 12 bytes (the 1.3 and 1.2 crypters, tickets, PBES2), so the
  arbitrary-length path exists for test vectors only.
- Tag: a bare `[u8; 16]` everywhere. `aead12.rs:89` has its own `TAG_LEN = 16`,
  and `pbes2.rs:356-363` has a literal `16`.
- Key: keys are `&[u8; N]` into the ciphers, but `tls/crypto/aead.rs:61
  Aead::from_key(alg, key: &[u8])` slices `key[..16]` or `key[..32]`. It panics
  on a short key, silently ignores trailing bytes, and decides the length by
  `alg` (see CON-008).

Shape proposed: a `Nonce96` type on both AEADs, with the variable-length path
behind an explicit `Gcm::encrypt_with_long_nonce`, which removes
`AeadError::InvalidNonceLength` from production entirely. A typed key per
algorithm (`AeadKey::Aes128([u8;16])`, ...) produced by the key schedule, which
removes the slicing.

## TYP-037 - The Poly1305 one-time key as a cloneable `[u8; 32]`

Reported by the tls-crypto-sym hunter.

`Poly1305::new(&[u8; 32])` is public and `Poly1305` is `Clone`. The
"single-use" invariant (`poly1305.rs:15`) lives only in prose. Shape proposed: a
`OneTimeKey` that `Poly1305::new` consumes by value, minted only by
`ChaCha20Poly1305::poly_key`, which makes "MAC two messages with one key" much
harder to write. The public `Poly1305` is otherwise unused outside
`chacha20poly1305.rs`, the tests and the wycheproof harness.

## TYP-038 - The HKDF PRK as `D::Output`

Reported by the tls-crypto-sym hunter.

`hkdf_expand::<D>(prk: &D::Output, ...)` (`kdf/hkdf.rs:42`) takes any digest
output as a PRK: a transcript hash, a Finished value, a raw digest. Shape
proposed: a `Prk<D>` newtype returned by `hkdf_extract`, plus an explicit
`Prk::from_secret` for TLS's derived secrets. `tls/crypto/schedule.rs` already
has a `Secret` type, so `Prk<D>` could be the schedule's `Secret` input.

## TYP-039 - `RngError::Unavailable` conflates four outcomes

Reported by the tls-crypto-sym hunter.

`RngError { Os(i32), Unavailable }` (`rng/mod.rs:42`). `Unavailable` means:
HMAC-DRBG reseed interval exhausted (`hmac_drbg.rs:191`); Windows
`ProcessPrng` returned 0 (`rng/mod.rs:320`); the wasm host reported success but
did not write the buffer, after the precise `FillError::Unwritten(&'static
str)` was thrown away (`rng/wasm.rs:86`); and Linux `getrandom` returned a bad
count (`rng/mod.rs:214`). A caller cannot tell "reseed me" (recoverable) from
"the OS source is broken" (fatal). Shape proposed: `ReseedRequired`,
`HostUnwritten(kind)` and `ShortRead`, with `Os(i32)` kept. See also BUG-007.

## TYP-040 - The PBES2 cipher choice and IV as a tuple

Reported by the tls-crypto-sym hunter.

`parse_cipher_algid -> (CipherChoice, Vec<u8>)` (`pbes2.rs:502`), with the IV
length re-validated per arm (`pbes2.rs:353,375`). Shape proposed:
`CipherParams::{Aes256Gcm { nonce: [u8;12] }, Aes256Cbc { iv: [u8;16] }}`,
parsed once, which makes the per-arm length checks unconstructible.

## TYP-041 - The two AEADs fail their infallible forms differently

Reported by the tls-crypto-sym hunter.

`ChaCha20Poly1305::encrypt` panics with `.expect("ChaCha20 input too long")`
(`chacha20poly1305.rs:122`), and `decrypt` with `panic!("{e}")` (`:177`). `Gcm`
instead has a curated `reject()` (`gcm.rs:435`). The TLS `Aead::decrypt`
returns `bool` (`tls/crypto/aead.rs:47`), which collapses `AeadError`
(InputTooLong versus TagMismatch). The hunter finds that fine for TLS, but notes
a typed result would cost nothing.

---

## HTTP

## TYP-042 - The core's error type mixes peer and usage errors; refusals are prose

Reported by the http-core hunter.

- `HttpError` is one flat enum. `is_peer_error` and `is_usage_error`
  (`error.rs:279-327`) are hand-kept lists that overlap (`InvalidTarget`,
  `InvalidHost`, `BareCr` and others are in both). The doc says "the call that
  returned the error tells which it was", which the type does not. A test
  (`error.rs:500`) checks that every variant is in at least one list, a
  pairwise-agreement test.
- `InvalidState(&'static str)` has about 15 call sites in `server.rs` and
  `client.rs` ("a request is already outstanding (raise
  Limits::with_pipeline_depth...)", "expect_continue needs a streamed body", "an
  upgrade request is hop-by-hop"). A driver that wants to retry on a new
  connection, or a test, has to compare strings. `Response::from_error`
  special-cases the variant so its text does not leak (`message.rs:214`), and
  otherwise prints `HttpError`'s `Display` into the body. That text is static
  today, but "never includes refused bytes" is a convention, not a structure.
- `InvalidLimit.limit: &'static str`: callers cannot match on which limit
  failed. The proxy maps every one to `Error::Invalid("proxy head limit")`
  (`proxy/handshake.rs:338-346`).

Shape proposed: two types. `poll()` returns `PeerError`, where each variant knows
its `Status` with no `Option` (see CON-041). Builders, `respond` and `send_*`
return `UsageError`. `InvalidTarget` from `Request::new` and `InvalidTarget` from
a request line become different values, so the overlap cannot exist. An
`InvalidState` enum (`NoRequest`, `AlreadyResponding`, `ConnectionGone`,
`PipelineFull`, `NotPipelinable`, `ExpectNeedsStream`, `UpgradeNotForwardable`,
...), which is also the natural home for the reasons `can_send()` folds into one
`bool` (CON-042). A `LimitKind` enum.

## TYP-043 - Limits that serve two meanings

Reported by the http-core hunter.

`max_start_line` also bounds the chunk-size line (`limits.rs:302`).
`max_header_bytes` also bounds the total of chunk extensions (`error.rs:146`)
and the total of interim heads (`client.rs:1136`). A caller who tightens header
bytes against header floods changes the chunk-extension budget without knowing.
The proxy's `head()` shows the confusion from outside: it passes a byte count
as the header-field count (`try_with_max_headers(self.limits.head.min(65_536))`).
Shape proposed: each budget gets its own named field. Defaults may still derive
from the others, as `trailer_bytes: None` already does.

## TYP-044 - Upgrade offers as a comma-joined byte string

Reported by the http-core hunter.

`ClientConn.upgrade_offer` is rebuilt as a comma-joined byte string
(`client.rs:660-666`) and parsed back by `switches_to_offered`. Shape proposed:
a small `UpgradeOffer` list of validated protocol tokens, owned by the
per-request record (see the `RequestPlan` entry in `structural.md`).

## TYP-045 - HTTP client body limits: four interchangeable `u64`s and two countdowns

Reported by the http-client hunter.

`Config.wire_limit`, `Config.body_limit`, `ClientLimits.buffered_body` and
`Request.limit` (`client.rs:53-55`, `limits.rs:41`, `request.rs:242`) are all
byte counts, all `u64`, applied at different layers: encoded bytes in
`decode::bounded`, decoded bytes in `Response.left`, and the `bytes()` helper.
Nothing stops one being passed for another. `Response::poll_read` also treats
`expected` from resume and `left` from the limit as two overlapping countdowns
(`client.rs:719-750`).

Shape proposed: `WireBytes` / `DecodedBytes` newtypes, or one `BodyLimits {
wire, decoded, buffered }` that `Request` overrides as a whole. One `BodyBudget`
with a typed "short" versus "over" outcome.

## TYP-046 - The HTTP client scheme policy as two mutually exclusive bools

Reported by the http-client hunter.

`https_only` and `https_or_loopback` (`client.rs:49-51`) are rejected together at
run time by `validate()` (line 101). Shape proposed: `enum SchemePolicy { Any,
HttpsOnly, HttpsOrLoopback }`, which cannot hold the bad pair.

## TYP-047 - "Off" with two spellings in the HTTP client config

Reported by the http-client hunter.

`pool_idle == 0` is folded into `max_idle_per_host = 0` in `Client::new`
(`client.rs:209-212`), so two knobs mean "no reuse". `ping_interval: Some(0)`
means off in `tick` (`session.rs:728`), and so does `None`. `validate` checks
`ping_timeout` only when the interval is `Some`, so `Some(0)` with a zero
timeout passes. `Redirect::Follow(0)` and `SameOrigin(0)` are invalid and are
rejected at run time. Shape proposed: `Option<NonZero…>` and nonzero-only
`Option<Duration>`, and `Redirect::Follow(NonZeroUsize)`.

## TYP-048 - The HTTP/1 exchange is keyed by a fake HTTP/2 stream id

Reported by the http-client hunter.

`const H1: StreamId = StreamId::ZERO` (`session.rs:25`). The active-exchange map,
`finish`, `end` (`if key == H1 { retire }`), `uploads`' stack array and
`readable` all treat stream 0 as "the HTTP/1 exchange", and `finish` checks
`job.protocol` again to decide whether a stream id is meaningful. Shape
proposed: `enum ExchangeKey { H1, H2(StreamId) }`, or better, split `Session`
per protocol (see the engine-adapter entry in `structural.md`).

## TYP-049 - Pool records as bare tuples and strings

Reported by the http-client hunter.

`Origin.connections: Vec<(Option<String>, Entry)>` and `failure:
Option<(Instant, Option<String>, Error)>` (`client.rs:146-150`). The pool key is
a `String` from `url.origin().ascii_serialization()`, and the partition is an
`Option<String>` (a URL path) compared to the failure's partition by `==`.
`Error::at_origin` re-serializes the origin separately. Shape proposed:
`OriginKey` and `RoutePartition(Option<String>)` types, plus a `DialFailure {
at, partition, error }` struct.

## TYP-050 - HTTP/2 header sensitivity as a parallel `&[bool]`

Reported by the http-client hunter.

`send_request_sensitive(parts, end, &sensitive)` (`h2/conn/mod.rs:2289`, built
in `session.rs:374`). The flags are indexed by position in `RequestParts.fields`.
The session then pushes `content-length` and `expect` after the user fields,
which get no flag only because they come last. Inserting any synthesised field
earlier would shift every flag onto the wrong field. Shape proposed: carry the
flag in the field (`(name, value, Sensitivity)` or `HeaderField::sensitive`).
That also removes a `Vec<bool>` per request (see `performance.md`).

## TYP-051 - A refused redirect comes back as an ordinary response

Reported by the http-client hunter.

`follow()` (`client.rs:540-597`): under `Redirect::Follow`, if `allowed` is
false (cross-origin with a body, or `SameOrigin` leaving the origin) or the body
cannot be replayed, the 3xx comes back as a normal `Response`. The caller cannot
tell "the policy refused" from "this was the final answer". Shape proposed: a
typed outcome, such as `Response::redirect_refused: Option<RedirectRefusal>`,
or an error kind. The redirect-policy extraction in `structural.md` makes it a
`RedirectStep::Refused(reason)`.

## TYP-052 - `straumr_http::Target` encodes a proxy concept as `tunnel: bool`

Reported by the proxy hunter.

The connector input carries `tunnel: bool` and `address`. Shape proposed: a
`RouteRequirement { Any, Tunnel }` enum on that struct.

---

## Server

## TYP-053 - Millisecond `NonZeroU64` next to `Duration`

Reported by the server hunter.

`blocking::Config::disconnect_poll_interval` and `head_read_slice`
(`blocking.rs:164,167`) and `Admission::accept_poll_interval` (`lib.rs:107`) are
milliseconds as `NonZeroU64`, while every sibling field is a `Duration`, and
`web::Config::read_slice` (`web/drive.rs:27`) is the same concept as a
`Duration`. `web::blocking::Server::serve` then has to reject a zero
`read_slice` at run time (`web/blocking.rs:199`). Shape proposed: a
`NonZeroDuration` (or `Slice`) newtype wherever a positive wait is required.

## TYP-054 - Body limits as bare positional integers of two types

Reported by the server hunter.

`App::route(method, path, max_body: u64, handler)` (`web.rs:658`), stored as
`Router<(u64, Handler)>`. `Body::collect(cap: usize)` adds a second cap of a
different integer type. `blocking::Config::collection_limit: usize` sits next to
`Limits::max_body: u64`, and `Default` has to `expect` that one fits the other
(`blocking.rs:197`). Shape proposed: one `BodyLimit(u64)` (or `ByteBudget`) for
the route limit, the collection limit and `Limits::max_body`, and a named
`RouteEntry { limit, handler }` in place of the tuple. See CON-052.

## TYP-055 - Route params as `Vec<(String, String)>` of raw text

Reported by the server hunter.

`Request::params` (`web.rs:315`) is a loosely keyed list looked up by linear
scan, and `param()` returns the raw percent-encoded text. The doc on
`decode_component` warns against decoding twice or using it as a path. Shape
proposed: `Params` holding `RawSegment` values, distinct from decoded ones.
`files::Directory::serve(raw: &str)` takes a `RawSegment`/`RawTail`, so "pass the
raw tail" is a type rather than a doc sentence.

## TYP-056 - A reply's body as paired `Option`s checked at run time

Reported by the server hunter.

`Reply { response, source: Option<Source>, upgrade: Option<Upgrade>, error,
offload }` (`web.rs:362`). `answer()` checks at run time that
`response.body_bytes().is_none() == source.is_some()` and that `tunnel ==
upgrade.is_some()` (`web/drive.rs:552-561`), and substitutes a 500 if not.
Shape proposed: `enum ReplyBody { Buffered, Stream { len, source },
Upgrade(Upgrade) }`, so the invalid combinations cannot be constructed and the
500 fallback is not needed for them.

## TYP-057 - The peer as `Option<SocketAddr>` with `None` meaning Unix

Reported by the server hunter.

The listener carries `peer: Option<SocketAddr>` where `None` means Unix
(`listener.rs:333,580`, `endpoint.rs:153`), and splits events into `Rejected`
and `RejectedUnix` for that reason (`listener.rs:18-27`). The web layer has a real
`Peer { Tcp, Unix, InProcess }` (`web.rs:285`) and converts with
`map_or(Peer::Unix, Peer::Tcp)` (`web/blocking.rs:290`). Shape proposed: use
`Peer` from the listener up, and fold the two `Rejected` variants into one.

## TYP-058 - Three adjacent bools on `answer()`

Reported by the server hunter.

`answer(w, c, cfg, reply, head, old, upgrade, bufs, info, workers)` carries
`#[allow(clippy::too_many_arguments)]` and three adjacent bools
(`web/drive.rs:537`). The 408 and head-error call sites pass `false, false,
false` (`:722,742`). `head` and `old` are facts about the request that the engine
already holds (`c.request()`), and `upgrade` is a capability of the wire, which
already exists as `Wire::takes`. Shape proposed: drop `head` and `old`, and
derive `upgrade` from `takes`.

## TYP-059 - Server outcomes a caller cannot branch on

Reported by the server hunter.

- `BodyError::Io(io::Error)` folds "unexpected HTTP body state", an engine
  invariant breach (`blocking.rs:490`), into the same arm as a socket error.
- `Cancelled(io::ErrorKind)` (`blocking/context.rs:6`) carries a kind callers
  cannot inspect: the field is private and there is no accessor. The reasons
  are a closed set (connection deadline, drain expired, forced stop, peer
  disconnected).
- `Driver::remaining` reports drain expiry and forced stop as
  `ErrorKind::Interrupted` (`listener.rs:426,431`), and `adapter::cancelled`
  remaps that to `ConnectionAborted` because `std` retries `Interrupted`
  forever (`adapter.rs:110`). One in-band `ErrorKind` serves as a control
  signal, and the remap is the evidence.
- `HeadErrors::response` (`blocking.rs:769`) and `Response::from_error` decide
  the status correctly, but the outcome reaches listener consumers only as
  `ListenerEvent::Failure { error: io::Error }`, so an operator cannot tell a
  slowloris from a malformed head without parsing prose.
- `runtime.rs:252-260 request_timeout` answers 503 on expiry, while upload
  timeouts answer 408. Those are different meanings, which is fine, but there is
  no typed outcome a logging layer can use to tell them apart except the status
  code.

Shape proposed: a cancellation-reason enum. A typed `Stop { Drain, Forced,
ConnectionDeadline }` error, converted to `io::Error` only at the public
`Read`/`Write` edge, which removes the `Interrupted` trap. A typed `Phase` plus
a typed cause (`Timeout`, `Malformed(HttpError)`, `Transport`, `Cancelled`) on
listener failures.

## TYP-060 - Clock pairs as two function pointers, re-stamped per driver

Reported by the server hunter.

Every config carries `clock` and `wall_time` separately (`blocking.rs:149-151`,
`web/drive.rs:15-17`). `ContextInfo::clock: Option<fn() -> Instant>` is
re-stamped by every driver (`web/drive.rs:152,655`, `runtime.rs:211`). The
blocking `Driver` also carries `clock_override: Option<&dyn Fn() -> Instant>`,
and nothing in the crate ever passes `Some`: a dead axis. Shape proposed: one
`Clocks` value (monotonic plus wall) owned by the connection, which retires
`clock_override` and the per-driver re-stamping.

---

## WebSocket

## TYP-061 - The WebSocket connection lifecycle as five loose bools

Reported by the ws hunter.

`Reader.received_close`, `Reader.eof`, `Writer.sent_close`, `Writer.failed` and
`Writer.timed_out` together encode one lifecycle. `Connection::state()`
(`conn.rs:1061`) works out `Open/Closing/Closed` from three of them. Then
`can_send` (`1103`), `check_can_send` (`806`), `feed_all` (`1208`), `poll_inner`
(`1441`), `on_time` (`1924`), `check_progress` (`1987`), `next_deadline`
(`2025`) and `should_close_transport` (`2103`) each test their own subset again.
Nothing stops `failed && !sent_close && received_close` from meaning different
things at different sites (see BUG-027).

Shape proposed: one `Phase` enum owned by the connection, for example `Open |
Closing { since } | Closed { by: ClosedBy, transport: TransportEnd }` with
`ClosedBy = PeerClose | Failed(WsError) | Wiped`. `state()`, `can_send` and
`should_close_transport` become matches on it. The hunter calls this the
`ed029df` move applied to ws, and CON-060's closing machine extends it.

## TYP-062 - Millisecond sentinels in one `u64`

Reported by the ws hunter.

`keepalive.rs:250` (`UNSET = u64::MAX`), `Clock` (all ten fields), `ms()`
(`305`), and `Ending.timeout/at` (`ending.rs:21-24`). `take_close_timeout`
(`conn.rs:2008`) has to turn `UNSET - 1` ("Duration::MAX") back into `UNSET`
("off"): two sentinel meanings in one `u64`. `on_time` clamps `now` to `UNSET -
1` so that a real time can never look like "unset". The comment says plain
`u64` keeps `Connection` small, but `Option<NonZeroU64>`-style niches cost
nothing, and the 512-byte size test (`lib.rs:155`) would still pass. Shape
proposed: `Option<Millis>` for instants, and `enum Timeout { Off,
After(Millis) }` for settings.

## TYP-063 - Role and mask source as two fields that must agree

Reported by the ws hunter.

`Writer.role` and `Writer.masks: Option<MaskGen>` are separate. `frame_size`
(`conn.rs:477`) decides "do we mask" from `masks.is_some()`, `raw_frame`
(`681`) from `(masks, role)`, `send_prepared` (`635`) from `role`, and
`check_can_send` (`807`) from both. A server with `masks = Some(..)` would mask
its output, a protocol error the peer must reject. `release_buffers` (`2138`)
does `masks.take()` and then puts it back, and during that window a client reads
as maskless. Shape proposed: `enum Endpoint { Server, Client(Masks) }` with
`Masks = Ready(MaskGen) | Unavailable`, so masking is a property of the
endpoint.

## TYP-064 - WebSocket refusals as `&'static str`

Reported by the ws hunter.

`WsError::InvalidArgument(&'static str)` and `InvalidState(&'static str)`
(`error.rs:82-86`) reach the caller only as prose, and the drivers have to branch
on them anyway (see BUG-027). Shape proposed: `enum Refusal { ControlTooLong,
CloseCodeNotSendable, ReasonWithoutCode, ReasonTooLong, CloseAlreadySent,
FragmentInProgress { kind }, OtherKindInProgress, ClientCannotSendPrepared,
HeaderBufferShort }`, which makes `Error::refused` an exhaustive match.

## TYP-065 - `HandshakeError` is four error types in one

Reported by the ws hunter.

It mixes server-side request refusals (`NotGet` ... `UnexpectedBody`),
client-side response failures (`NotSwitching`, `AcceptMismatch`,
`UnexpectedExtension`), caller configuration errors (`InvalidRequest` is used
for bad `OriginPolicy::allow` entries, bad `with_hosts` entries and bad
`write_request` arguments; `InvalidExtraHeader`; `InvalidStatus`), URL errors
(`InvalidScheme`, `InvalidUrl`, `ParserDisagreement`), dial preconditions
(`ProxyCredentialToServer`) and reader misuse (`BufferShrank`). `status()` gives
400 for every client-side or config variant, where that status means nothing
(`error.rs:314`), so a server that matches on `status()` can be handed a client
error and answer 400 with no complaint.

Shape proposed: `RequestRefusal` (each variant carries its status, with no
default arm), `ResponseRejected`, `ConfigError` and `UrlError`. Only
`RequestRefusal` gets `status()` and `write_response()`.

## TYP-066 - Transport security as `bool`, `Option<bool>` and `certificate: bool`

Reported by the ws hunter.

`WsUrl.secure` (`url.rs:35`), `AcceptPolicy.secure: Option<bool>`
(`policy.rs:277`) and `DialError::Tls { certificate: bool }` (`dial.rs:453`). The
`Option<bool>` is a tri-state ("TLS", "plain", "unknown, maybe behind a proxy")
whose meaning lives in the docs only. Shape proposed: `enum Transport { Plain,
Tls }`, and for the policy `enum Endpoint { Known(Transport), BehindProxy }`. A
`Scheme { Ws, Wss }` owns the default port (CON-062).

## TYP-067 - WebSocket configuration strings validated later, or never

Reported by the ws hunter.

- `OriginPolicy::AllowList { origins: Vec<String> }` is a public enum variant,
  so it can be built unvalidated, and the unit test does exactly that
  (`policy.rs:906`). `OriginPolicy` is `#[non_exhaustive]`, but its variants
  and fields are public, so outside code can match on them and build
  `AllowList` directly. Every `permits()` parses every entry again
  (`policy.rs:240`).
- `AcceptPolicy.hosts: Vec<String>` is parsed again on every `check`
  (`policy.rs:482`).
- `ClientHandshake.protocols: Vec<String>`, `.origin: Option<String>` and
  `.headers: Vec<(String, Vec<u8>)>` are checked only at `write_request`. The
  builder accepts garbage, and the error turns up later as `InvalidRequest`,
  `InvalidProtocol` or `InvalidExtraHeader`.

Shape proposed: an owned `WebOrigin` (scheme, host, effective port), an
`Authority` (host plus optional port), `Token`/`Subprotocol` and `ExtraHeader`,
each checked once at construction, with `with_protocols`, `with_origin` and
`with_header` returning `Result` or taking the validated type. Make
`OriginPolicy` opaque.

## TYP-068 - `ServerHandshake` as a string with an index array

Reported by the ws hunter.

`buf: String` plus `ends: [usize; 4]`, with `part(i)` using the magic indices
0..3 (`handshake.rs:179-187, 479`). Protocols are joined with `,` and split
again. Shape proposed: a typed record (`target: Range`, `host: Range`, `origin:
Option<Range>`, `protocols: SmallVec<Range>`) over the one buffer, which keeps
the single allocation and removes the index arithmetic. `host` is stored as the
parsed `HostPort`, because policy parses it again.

## TYP-069 - `Decision` is not a proof that policy ran

Reported by the ws hunter.

`AcceptPolicy::check` returns `Decision { protocol: Option<&str> }`. Then
`response_fields(protocol)` and `write_response(protocol)` each check again that
the protocol was offered (`handshake.rs:653, 693`). Any `Option<&str>` will do,
and `ResponseFields` can be built without a policy check at all, which is what
the straumr-server docs do (BUG-025). Shape proposed: `Decision` (or an
`Accepted<'h>` token) with a non-public constructor is the only way to get
`ResponseFields` or `write_response`.

## TYP-070 - WebSocket message shapes

Reported by the ws hunter.

`Message::Close(Option<(CloseCode, String)>)` is a bare tuple next to the
borrowed `CloseFrame`. `Message::Ping(Vec<u8>)` and `Pong` do not limit the
payload to 125 bytes, so `send(&Message::Ping(vec![0;200]))` is a run-time
refusal. Shape proposed: an owned `CloseFrame` and a `ControlPayload` (at most
125 bytes, checked at construction).

## TYP-071 - Two entropy callback types, and a nonce flag doing double duty

Reported by the ws hunter.

`keys::MaskEntropy` returns `Result<(), WsError>`, and `dial::Entropy` returns
`Result<(), HandshakeError>` and is adapted at `dial.rs:236`. The `keys.rs`
module doc claims to own the nonce, but `handshake.rs` calls `fill_entropy`
directly. `ClientHandshake::new()` draws a nonce from the OS even when it is used
with a `Dialer` that has its own entropy and replaces it at once
(`dial.rs:219`). Under a sandbox that filters the call, it builds an `unusable`
handshake that `with_fresh_nonce` then quietly marks usable again. That is
correct, but the flag does double duty. Shape proposed: one `Entropy` type in
`keys.rs`, used for nonce and masks alike, and a handshake constructor that
takes its entropy rather than drawing it eagerly.

## TYP-072 - `Refusal` keeps raw head bytes and re-parses them on every access

Reported by the ws hunter.

`Refusal { status, head: Vec<u8> }` runs `split()` again on each `headers()` or
`header()` call and in `Debug` (`head.rs:222-249`), and silently returns nothing
if that fails. Shape proposed: parse it once into `(status, Vec<(Range,
Range)>)`.

---

## Proxy

## TYP-073 - The proxy `Error` is mostly prose; its two real axes are implicit

Reported by the proxy hunter.

`error.rs`: `Invalid(&'static str)`, `Unsupported(&str)`, `Protocol(&str)`,
`Pac(&str)`, and the `Fetch(&str)` / `Evaluate(&str)` / `Native(&str)` cases of
`PacFailureCause`. More than 60 construction sites pass a free-form string, so
nothing can branch on "response head too long" versus "login took too many
requests" versus "SOCKS address type". Specifically:
- `Error::Pac("the script takes too long")` is used for both worker quarantine
  and a spent budget, so a caller cannot tell a script that loops forever from a
  slow network.
- `Error::Unsupported("no Windows identity for this login")` from SSPI hides
  the SSPI status code.
- `Error::WinHttpSettings(u32)` is typed, but WinHTTP PAC failures go through
  `Error::Pac(&str)` (`winhttp.rs:244`) and lose the code.

Two axes that matter are absent: whose fault it was (origin, proxy, local
configuration, PAC script), spread today over the variant names (`OriginDial`,
`ProxyDial`, `ProxyTls`, `OriginTls`, and `Io` meaning "the proxy broke"); and
whether the proxy said anything, tracked by `AttemptProgress` in three
`AtomicBool`s and then lost by the error. BUG-031 shows five functions rebuilding
them from variant lists.

Shape proposed: `Error { stage: Stage, peer: Peer, answered: bool, kind: Kind
}`, or nested enums such as `Kind::Protocol(ProtocolViolation)` with a closed
`ProtocolViolation` enum. `Display` becomes a function of the type. The dead
`Error::Dial` goes.

## TYP-074 - The proxy target scheme as a `String`

Reported by the proxy hunter.

`Target.scheme: String` (`proxy.rs`). Several places branch on string
compares: `slot()` (`"http" | "ws"`, `"https" | "wss"`), `http.rs:50`
(`target.scheme() == "http"`), `HttpConnector::path_dependent` (`url.scheme() ==
"http"`), and `pac_url()`. `Target::new("imap", …)` and `"http"` share one
representation. The security rule "only the origin of a secure URL is shown to
PAC" depends on `slot()` returning `Https`. `straumr-ws::http_url` maps ws to
http before the connector sees it, so the `"ws"` arms in `slot()` are reachable
only through `Target::new("ws", …)`.

Shape proposed: `TargetScheme { Http, Https, Ws, Wss, Other(Lowercase) }` with
`is_secure()`, `default_port()` and the proxy slot as methods (see CON-062).

## TYP-075 - The proxy handshake state as loose bools and a mixed enum

Reported by the proxy hunter.

`handshake.rs` keeps `disclosed`, `accepted`, `renewed` and `secret` (bools),
`legs` and `left` (counters), `exchange: Option<…>`, `digest:
Option<Arc<Session>>` and `next: Vec<u8>` side by side. `State` mixes the HTTP
states (`Head`, `Body`, `Chunked`, `Reconnect`) with the SOCKS states
(`Method`, `Login`, `Socks5`, `Socks4`), and each SOCKS state reads fields that
exist only for CONNECT, and the reverse. `Handshake::with` calls
`provider.filter(|p| !is_socks && p.wants(proxy))`, reading the provider policy
even when the scheme makes it irrelevant.

Shape proposed: the `ed029df` typestate move, `enum Handshake {
Connect(ConnectHandshake), Socks4(..), Socks5(..) }`, with login progress as
`Login::{None, Basic { disclosed }, Digest { session, renewed }, Exchange {
scheme, ex }}`. "Digest once a provider is active" and "Basic after a disclosed
Digest" then become states that cannot be built, rather than bool combinations
in `challenged()`.

## TYP-076 - `Plan { full_budget, forward }` and three progress atomics

Reported by the proxy hunter.

In `connector.rs`, `mark_down` reads `contacted && !proxy_ready && (full_budget
|| !Timeout)`, and error selection reads `silent || answered`. Shape proposed: a
single monotonic `Reach { NotStarted, Dialing, ProxyReady, Answered }` (one
`AtomicU8`) and `Budget { Full, Shared }`, which make the ladder readable and its
order explicit.

## TYP-077 - Proxy `Limits` are public and unvalidated

Reported by the proxy hunter.

`Limits { head, total, legs: usize }`. `head: 0` makes `HttpLimits::try_with_*`
fail on every reply as `Error::Invalid("proxy head limit")`, during the
handshake rather than at configuration time. `legs` counts requests and `head`
counts bytes, and both are bare `usize`. Shape proposed: `NonZero` fields and a
validating constructor.

## TYP-078 - Host patterns: the same `*.` syntax with different apex meanings

Reported by the proxy hunter.

`LoginPolicy.hosts: Vec<String>`, where `*.x` means "below x, not x itself";
`bypass::Rule::Suffix`, where `*.x` means "x and below"; and PAC
`dnsDomainIs`, which is a literal suffix. This is intended, but it is the same
syntax with no shared type, and nothing ties the documented behaviours together.
Shape proposed: a `HostPattern` type with an explicit `apex: bool`.

---

## SFTP

## TYP-079 - Remote paths as `&[u8]`, with swappable pairs

Reported by the sftp hunter.

A remote path is `&[u8]` everywhere: `client.rs` methods, `Request` fields, the
checkpoints, `InterruptedUpload` and `Error::CommitUnknown`. `check_path`
(`wire.rs:841`) runs in `put_path` and again at the start of nearly every
`Client` method (`client.rs:428, 485, 491, 496, 501, 511, 561-562, 568-569,
576-577, 584-585, 591, 617, 688, 901, 1043, 1193`). The comment at
`client.rs:424` explains the second check: an invalid call must not settle
requests left by another operation. That is a legitimate re-check, but a type
would make it unnecessary.

Swappable pairs: `rename(from, to)`, `posix_rename(from, to)`, `hard_link(from,
to)` and `symlink(target, link)`. `Request::Symlink` puts the fields on the wire
in OpenSSH order, the reverse of the draft (`wire.rs:331`, `api.rs:135`), so a
swap there is a real hazard.

Path grammar is decided in three places: `create_dir_all` splits on `/` and
skips repeated slashes (`client.rs:513`); `temporary_name` finds the last
component and refuses `""`, `.` and `..` (`client.rs:1343`); and
`RemoteName::in_dir` joins (`types.rs:268`). `show(path)`, which calls
`sanitize_line`, runs again for each error and each `RemoteFile`.

Shape proposed: a `RemotePath` validated when built (non-empty, no NUL), which
cannot fail during encoding and leaves no entry point that could forget the
check. It owns `parent()`, `file_name()`, `ancestors()`, `join(&RemoteName)` and
`Display`. `SymlinkTarget` (opaque bytes, which may be relative or dangling) for
the symlink target, so the compiler catches a swap.

## TYP-080 - SFTP status codes as `u32`

Reported by the sftp hunter.

`wire::status` is a module of `u32` constants. `Status.code: u32`,
`Error::Status { code: u32 }` and `Error::status() -> Option<u32>` carry the
value. Classification is by integer comparison at `client.rs:1323` (`ok`),
`:375` (commit succeeded), `:384` (the temporary file is gone: OK or
NO_SUCH_FILE), `:844` (fstat unsupported: FAILURE or OP_UNSUPPORTED), `:649, 781,
995` (EOF), `session.rs:248, 266`, and `error.rs:175, 180, 295-300` (not found,
permission denied, the `io::ErrorKind` mapping). `client.rs:530` mints its own
`Error::Status { code: FAILURE, message: "exists and is not a directory" }`, a
server status the server never sent.

Shape proposed: a `#[non_exhaustive] enum StatusCode { Ok, Eof, NoSuchFile,
..., Other(u32) }` with methods for these questions (`means_absent`,
`means_unsupported`). `Error::Status` is constructed only from a real `Status`,
and the client-made case becomes `Error::NotADirectory { path }`.

## TYP-081 - SFTP handles as `Vec<u8>`

Reported by the sftp hunter.

`Reply::Handle`, `RemoteFile.handle`, `Client.transient` and `Client.closing`.
The `MAX_HANDLE` bound is checked at decode (`wire.rs:606`) and again in
`close_abandoned` (`session.rs:148`). Handles and paths are both `&[u8]` in
`Request`. Shape proposed: a `Handle` that only the decoder can make, which
makes the second check unnecessary and stops a path being passed where a handle
goes.

## TYP-082 - SFTP errors that say *what* only in prose

Reported by the sftp hunter.

- `LimitExceeded(&'static str)` mixes the caller's own limit ("the file is
  larger than the caller allows", `client.rs:922`; `max_entries`), a fixed limit
  of the crate (`MAX_LISTING`, `MAX_OUTSTANDING`, "a file offset beyond 64
  bits") and an encoder overflow. Shape: `LimitExceeded(Limit)` with `MaxSize {
  limit }`, `MaxEntries`, `ListingBytes`, `Outstanding`, `RequestTooLong` and
  `Offset`.
- `TimedOut(&'static str)` covers connect, the session deadline, no progress
  and (through `last_words` and shutdown) cleanup. `client.rs:204-205` already
  makes the distinction and then flattens it to text. Shape:
  `TimedOut(Timeout)` with `Connect`, `Deadline` or `Idle`.
- `Changed(String)` has four causes (size or time differs from the checkpoint,
  shorter than the checkpoint, ended before its size, changed during the
  transfer; `client.rs:939-1027, 1100`). A resuming caller wants to tell "start
  over" from "retry later". Shape: a `Change` enum.
- `Unsupported(&'static str)` mixes extension names (`client.rs:610`) with
  "stating the size of an open file" (`client.rs:1098`). Shape:
  `Unsupported(Capability)` (see CON-072).
- `Protocol(String)` is fine for a bug report, but a hostile listing name
  needs its own non-fatal variant (`UnsafeName`, see BUG-035).
- `Failure.exit: Option<String>` (`error.rs:12`) is an `ExitStatus` rendered to
  text in both drivers (`blocking.rs:202`, `tokio.rs:268`). Shape: typed
  `Option<i32>` code and signal fields, rendered in `Display`.
- `PipeFailure.operation: &'static str` and `Error::Status.operation:
  &'static str` are closed sets. Shape: `PipeOp::{ReadOutput, WriteInput,
  FlushInput, ReadStderr, Wait, Kill, Reap}`, and an `Op::{Stat, Open, Rename,
  ...}` derived from the `Request` variant instead of passed beside it, which
  removes the risk of passing `"rename"` for a `PosixRename`.

## TYP-083 - SFTP open flags and modes

Reported by the sftp hunter.

`Sftp::open(path, flags: u32, attrs)` is public, and `wire::open` documents
"TRUNCATE needs CREATE" and "EXCLUSIVE needs CREATE" (`wire.rs:57-59`) without
enforcing either. The client builds flags in three places (`client.rs:926,
1071-1077, 1235`). `permissions: Option<u32>` serves both as `st_mode`, which
includes the type bits (`is_dir`/`is_file` read `S_IFMT` from it), and as the
chmod argument (`with_permissions`, `set_permissions(mode: u32)`,
`UploadOptions.mode`, `create_dir(mode)`), so a caller can pass `S_IFDIR | 0o755`
to chmod.

Shape proposed: an `OpenOptions` builder, as in std, that cannot express an
invalid combination and that the client's three sites use. A `Mode` type
(permission bits only, masked to `0o7777`) and a `FileType` derived on read.

## TYP-084 - Tuples and loose maps in SFTP `Attrs`

Reported by the sftp hunter.

`uid_gid: Option<(u32, u32)>` and `times: Option<(u32, u32)>` (accessed,
modified) can both be swapped silently on construction. `mtime()` widens to
`u64` while the wire value is `u32`, and `DownloadCheckpoint.mtime: Option<u64>`
stores the widened value. `extended: Vec<(Vec<u8>, Vec<u8>)>` and the session's
`extensions: Vec<(Vec<u8>, Vec<u8>)>` (public through `Sftp::extensions()`) are
loosely keyed maps. `Session::supports(name, version)` takes two bare byte
slices that can be swapped.

Shape proposed: named structs `Owner { uid, gid }` and `Times { accessed,
modified }` with a `SystemTime` accessor, and a small `Extensions` type with
`get(name)` and `supports(Extension)`.

## TYP-085 - SFTP booleans that are really variants

Reported by the sftp hunter.

- `is_ssh: bool` selects how a startup failure is classified (see BUG-038).
- `SshCommand { accepts_new: bool, inherits_environment: bool }` and
  `build_command(_, snapshot_environment: bool)`: three booleans describing
  one environment policy (`Isolated`, `Inherit`, or `Snapshot(Vec<(OsString,
  OsString)>)`). The comment at `ssh.rs:247` says `Command` hides its
  inheritance setting, which is why the policy should be owned data, not
  rebuilt from `Command` afterwards. Today `ValidatedSshConfig::command`
  rebuilds the command with `skip(2)` to drop the old `-o ConnectTimeout=` pair
  (`ssh.rs:184`), which depends on the argument layout chosen at `ssh.rs:393`.
  Keeping the arguments as data and rendering the `Command` last removes that
  positional coupling.
- `SessionOptions.chunk_size: u32` ("zero requests one byte") and `window:
  usize` ("zero requests one slot") should be `NonZeroU32` and `NonZeroUsize`.
  The clamps at `client.rs:813, 824, 835` exist only because of the zero case.
- `SessionOptions` timeouts are validated only at connect (`types.rs:38`). A
  `SessionOptions::new()` builder or a validated wrapper would give the same
  "nothing was started" guarantee earlier. The hunter calls this low priority.
