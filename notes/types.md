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
  The WebSocket handshake still has to call core's `HostPort::parse`
  to turn it into an endpoint for policy.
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
`.authority()`. The proxy normalises the host once in `parse_host`. Keep
the numeric-host restriction on concrete endpoints in core's `HostPort`
when exposing parsed authorities. The loopback classifier in BUG-016 hangs off this type.
The hostname module move is in `structural.md`.

## TYP-002 - HTTP status as a bare `u16`

Reported by the http-core and ws hunters.

`Response::new(u16)`, `Response::clear(u16)`, `ResponseHeadRef.status`,
`ResponseHead::status() -> u16`, `is_tunnel(Method, u16)`,
`status_allows_body(u16, Method)`, `is_redirect(u16)`,
`has_complete_representation(u16)`, `status_class(u16) -> Option<_>`,
`reason_phrase(u16)` and `HttpError::status() -> Option<u16>`. In ws:
`Refusal::status() -> u16`, `write_refusal(status: u16, ..)` (which checks
400..=599 at run time), and `verify(status: u16, ..)`.

HTTP core validates status when writing and parsing a head.
`status_class` returns `Option` only because
the input may be out of range. `straumr-http` converts the same value to
`http::StatusCode` at `session.rs:236` and `:598` with `map_err(|_|
Error::Protocol)`, a third range check. The class predicates are written out as
`(100..200).contains(&status)` at `response.rs:127`, `:369`, `client.rs:1127`,
`server.rs:1190` and `:1210`, `proxy/handshake.rs:361`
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

## TYP-004 - Use supported suite identities in configuration and sessions

Expose `SupportedCipherSuite` at the TLS API and use it in builder
restrictions, engine configuration and negotiated-suite getters. Decode raw
wire and persistence fields at their boundaries. In TLS 1.2 and TLS 1.3
stored sessions, use `Option` for an unknown suite and derive the hash from
the known suite rather than storing a separate hash for the same fact.

## TYP-005 - Carry typed schemes through the signer API and close registry IDs

Use `signature_registry::SignatureScheme` for signer requests, offered
schemes, pending signatures and negotiated peer signatures. Migrate scheme
lookups and policy advertisements to typed arguments when the engine callers
can change. Replace string registry identity and equality with a closed
identifier while retaining parsing for configuration strings.

## TYP-006 - Unify PSS and DigestInfo metadata with SHA-2 identities

Move PSS digest identity and output length to `hash::HashId` across X.509
and RSA. Dispatch the runtime MGF1 digest through the shared identity and
derive PKCS#1 DigestInfo prefixes from the same digest OIDs X.509 uses.
Keep the set of TLS suite hashes limited to implemented suites.

---

## TLS

## TYP-007 - Adopt typed certificate preferences and negotiated values in the engines

Expose and use the codec's `CertType` and `CertTypePreference` in
configuration, negotiation state and public getters. Consolidate default
handling and X.509-only checks through the preference type. Preserve
unknown values in peer offers and ensure a selected type is supported and
was offered before using it.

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
  (`SessionScope::offerable` in `conn/resume/client.rs`).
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

## TYP-018 - The peer certificate chain as `&[Vec<u8>]`

Reported by the tls-session hunter.

`peer_certificates() -> &[Vec<u8>]`, `Evidence::chain: Vec<Vec<u8>>`,
`PeerCertificates::chain` and `Identity::cert_chain`. Nothing distinguishes
"leaf first, as received", "verified path" and "our own chain". Shape proposed,
as the smallest step: a `CertChain` / `CertificateDer` newtype with a leaf
accessor and no empty chain, owned by pki.

---

## PKI

## TYP-022 - Require an instant at the TLS staple boundary

Change `check_stapled_ocsp_for_issuer` in `tls/pki/revocation.rs` to take
`&Time`. Pass the checked instant directly from the TLS 1.2 and 1.3 clients
and the resumption path in `tls/connection.rs`. Update the PKI tests with
those callers. Today the helper accepts a missing instant and rejects it
at runtime.

---

## Crypto primitives

## TYP-028 - Type key agreement peers and guard shared secrets

Use a common EC public point type for ECDSA and ECDH. Bind the peer to the
private key's curve before agreement. Use `X25519PublicKey` for
`X25519PrivateKey::public_key` and `diffie_hellman`. ECDH still returns a
plain vector, and X25519 and ML-KEM return bare arrays. Give all three a
wipe-on-drop shared secret type and migrate the TLS key shares, hybrid
combiner, X.509 callers and tests together.

## TYP-443 - Key agreement generators accept an unmarked random source

`BoxedEcdhPrivateKey::try_generate` and `X25519PrivateKey::try_generate`
require only `RngCore`. The TLS client constructors in `tls/conn/client.rs`
and `client12.rs` pass that bound through to ephemeral key generation.
Require `CryptoRng` throughout these call chains, including
`tls/crypto/kex.rs`, as ECDSA generation already does. Replace the
panicking X25519 `generate` helper in the remaining TLS, X.509 and EC
tests with explicit handling of `try_generate`.

## TYP-030 - Key-policy rejections flatten to `Malformed`

Reported by the tls-crypto-asym hunter.

The SPKI reader and the EC registry map every `ec::Error` to
`x509::Error::Malformed` or `Verification` (`AnyPublicKey::from_spki_der` for
the point, `verify_ecdsa_key` in `signature_registry/ec.rs` for the signature),
so "point not on curve" (`InvalidInput`) and "bad encoding" (`Malformed`) become
the same thing. The RSA
parsers return `der::Error::Malformed` for key-policy rejections
(`rsa/codec.rs`, `rsa/encoding.rs`), while the checked
constructor returns `rsa::Error::InvalidLength` / `InvalidKey` for the same
verdicts. A caller cannot tell "a 20000-bit modulus was refused by policy" from
"the DER was truncated", which matters for the "key too large or too small"
diagnostics that `RsaPolicy` exists to produce.

Shape proposed: a `KeyRejected { reason: KeyRejectReason }` (`ModulusBits {
bits, policy }`, `Exponent`, `EvenModulus`, `NotOnCurve`, ...) carried through
`x509::Error` unchanged.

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

## TYP-052 - Type the route requirement on `straumr_http::Target`

Replace `tunnel: bool` with `RouteRequirement { Any, Tunnel }`. Update
the HTTP client, the WebSocket dialer and its connector contract test,
and `straumr-proxy/src/forward.rs` together. Only `Any` permits forwarding.
WebSocket upgrades require a tunnel even for plain HTTP.

---

## Server

## TYP-054 - The parser body limit still takes a bare integer

`straumr-http-core/src/limits.rs` takes and returns `u64` in
`Limits::with_max_body` and `Limits::max_body`. Move the server's
`BodyLimit(u64)` into http-core so the parser, route and collection APIs can
share the type. Migrate the parser callers across crates, keeping the parser
ceiling independent of the application budgets.
