# Structural hunt: tls-session

Scope: `crates/straumr-tls/src/tls/` without `conn/` and `pki/`, plus `src/stream.rs`,
`src/stream/asynchronous.rs`, `src/connector.rs` and `src/lib.rs`. I read code only. I ran no
builds or tests. Where a finding reaches into `conn/`, I say so.

The short version: `connection.rs` (5.5k lines, about half of them tests) is three things in
one file. It is a version/role dispatcher written as hand-rolled `match` arms (six engine
variants and two "auto" front ends, each re-dispatching about 30 accessors). It is a
`Config` to engine-config translator, written four times over. And it is the resumption-evidence
policy. The domain registries that should own suites, signature schemes, cert types and the
error-to-alert mapping are spread across `connection.rs`, `crypto/suite.rs`, `conn/client12.rs`,
`signer.rs` and four engine files. Several of those copies already disagree.

---

## 1. Axes that should be types

### 1.1 Cipher suite as `u16` on the public surface and in `Config`
- `Config::cipher_suites: Option<Vec<u16>>`, `ConfigBuilder::cipher_suites(&[u16])`,
  `Connection::negotiated_cipher_suite() -> Option<u16>`, `CommonOpts::cipher_suites: Option<&[u16]>`.
- Internally there is already `codec::CipherSuite(u16)`, plus `SuiteParams` (1.3) and
  `SuiteParams12` (1.2). The public API throws all of that away. `restriction_allows_tls13/12`
  compare `l.contains(&s.suite.0)` on raw integers.
- What to do: add a public `CipherSuite` enum (the way `NamedGroup` already works, with `ALL`,
  `name()`, `from_codepoint()`, `version()`), backed by one registry (see 2.2). A typo'd suite
  could then not be constructed at all. Today it is caught only by the runtime
  `NoUsableCipherSuites` check, and only when *every* entry is wrong. A list like
  `[0x1301, 0x1031]` silently drops the typo.

### 1.2 Signature scheme as `u16` across the signer API
- `SignatureRequest::scheme: u16`, `HandshakeSigner::schemes() -> Vec<u16>`,
  `start_sign(scheme: u16, ..)`, `SigningKey::External { schemes: Vec<u16> }`,
  `Connection::peer_signature_scheme() -> Option<u16>`, and `pending_signature() -> Option<(u16, Vec<u8>)>`
  on every engine adaptor.
- `codec::SignatureScheme` exists, and `config.rs:1423` / `signer.rs:331` re-wrap the raw value.
- `LocalSigner::start_sign_with_entropy` (signer.rs:338) *ignores* `scheme` for non-RSA keys
  ("informational"). A scheme the key cannot sign is never refused there. It signs with the
  key's own scheme, and the peer then rejects the signature. A typed `SignatureScheme` together
  with a `key.can_sign(scheme)` check makes that refusal local and typed.

### 1.3 Certificate-type preference as `Vec<u8>` with the magic `[0]`
- `Config::server_cert_type_preference` / `client_cert_type_preference: Vec<u8>`, defaulting to
  `vec![0u8]`. The meaning "X.509 only" is decided by comparing to the literal `[0]` in
  `prepare_client` (connection.rs:282, :290) and `Config::validate` (config.rs:817), with
  `codec::cert_type::{X509, RAW_PUBLIC_KEY}` consts redeclared locally in
  `peer_raw_public_key` / `own_raw_public_key` (connection.rs:1965, :1979).
- The builder maps an empty list to the default. Any other byte (1 = OpenPGP, 7, 255) is
  accepted into the config, and nothing types it out.
- What to do: `enum CertType { X509, RawPublicKey }`, plus a `CertTypePreference` that cannot be
  empty and has an `is_x509_only()`. That method would be the single answer to the question
  in 2.5.

### 1.4 `ServerAuth` mode read as three different booleans
- `opts.rs:173` `verify_certificates = matches!(server_auth, Builtin)`,
  `connection.rs:2061` `verifies(cfg) = !matches!(server_auth, Dangerous)`,
  `connection.rs:310` `verified = matches!(server_auth, Builtin)`,
  `connection.rs:293` `own_verifier = ... || matches!(server_auth, Platform(_))`.
- These are four projections of one enum, computed ad hoc, and two of them share a name
  ("verify") with opposite treatments of `Platform`. Put `ServerAuth::{checks_chain_builtin,
  requires_name, runs_own_verifier}` on the enum and delete the free functions.
- `connector.rs` has a parallel `Trust { Mozilla, Roots, Platform, Dangerous }` enum that
  re-encodes the same axis plus a root source. It could hold a `ServerAuth` plus a root choice.

### 1.5 Server name as `Option<String>`, with `""` meaning "no SNI"
- `resolve_server_name` (connection.rs:2071) turns `None` into `""` when verification is off,
  and the engines treat `""` as "omit SNI". `prepare_client` keeps empty strings unnormalised
  (`other => other.map(String::from)`).
- A `ServerName` type (`Dns(ReferenceName) | Ip(IpAddr) | None`) produced once in
  `prepare_client` would remove the `""` sentinel and the IP-literal handling now left to
  `pki::reference_name`. It would also let `ResumptionSession::valid` take a proven name, not
  an `Option<&str>`.

### 1.6 Peer certificate chain as `&[Vec<u8>]`
- `peer_certificates() -> &[Vec<u8>]`, `Evidence::chain: Vec<Vec<u8>>`,
  `PeerCertificates::chain`, `Identity::cert_chain`. Nothing distinguishes "leaf first, as
  received", "verified path" and "our own chain". `ResumptionSession::valid` re-parses
  `chain.first()` from DER on every resumption. A `CertChain`/`CertificateDer` newtype (leaf
  accessor, no empty chain) is the smallest step. The pki scope would own it.

### 1.7 Ticket lifetime, early-data size and record-size limit as bare integers
- `ticket_lifetime: u32` is range-checked in `validate` against `1..=TICKET_LIFETIME_MAX`.
  `max_early_data_size: u32` uses `0` to mean "off". `record_size_limit: Option<u16>` is never
  validated in this scope: RFC 8449 says values below 64 are illegal, and I found no check
  between `ConfigBuilder::record_size_limit` and the engines.
- `TicketLifetime(NonZeroU32 ≤ 7d)`, `Option<NonZeroU32>` for early data, and a
  `RecordSizeLimit(u16 ≥ 64)` move all three checks to construction.

### 1.8 Failures that reach callers only as prose
- `stream.rs:93`: "too much TLS traffic without data" (the quiet-bytes bound) is
  `io::Error(InvalidData, &str)`. No `tls::Error` variant exists for it.
- `stream.rs:104`: "TLS EOF without close_notify" is `io::Error(UnexpectedEof, &str)`. A
  truncation is a security-relevant outcome (the `received_close_notify` doc says callers must
  treat it as a truncation attack). An HTTP layer has to string-match or rely on the kind.
- `stream.rs:139`: "TLS output is still queued" uses `io::Error::other`.
- `asynchronous.rs:197`: "TLS signer needs an external readiness driver" is `Unsupported`.
- `connector.rs:93`: "enable webpki-roots or provide explicit trust".
- Every engine error goes through `invalid(e)` as `InvalidData`. It can be downcast, but nothing
  says so, and the poisoned path returns a bare `BrokenPipe` that has lost the original error
  (`check()`, stream.rs:147). A caller that missed the first error never learns why.
- What to do: one `StreamError` (or new `tls::Error` variants `QuietLimit`, `Truncated`,
  `OutputQueued`, `SignerNeedsReactor`) wrapped in `io::Error`. Keep the first error in the
  poison latch (`failed: Option<Error>`) and replay it.

### 1.9 Two progress enums for one question
- `HandshakeStatus { Complete, WantRead, WantWrite }` and `Step { WantRead, WantWrite,
  WantSigner, Complete }` are both public, and `drive()` is implemented by calling
  `handshake()`. `HandshakeStatus::WantRead` carries a doc warning that it may really mean
  "a signature is pending". That ambiguity is exactly what `Step` fixes. Drop
  `HandshakeStatus` (pre-1.0) and keep `Step`.

---

## 2. Decisions made in more than one place

### 2.1 Which alert answers a local error (four tables, already disagreeing)
- Sites: `conn/client.rs:3651`, `conn/server.rs:4237`, `conn/client12.rs:2404`,
  `conn/server12.rs:2150`, each a full `match Error -> AlertDescription`, plus the shared
  prefix `Error::certificate_alert` (error.rs:413), plus `Platform::verify` (connection.rs:219),
  which applies `certificate_alert().unwrap_or(BadCertificate)`.
- They already disagree:
  - `Error::MissingExtension` maps to `missing_extension` on the 1.3 engines, but to
    `handshake_failure` (the default arm) on both 1.2 engines.
  - `Error::UnsupportedExtension` maps to `unsupported_extension` on client12, but
    server12 has no arm, so it falls to `handshake_failure`.
  - `Error::InappropriateFallback` is mapped by both servers and neither client. That is
    harmless today, but it is an accident of who emits it.
  - `Error::ExtendedMasterSecretRequired`, `OutputBufferFull`, `NotTls`, `UnsupportedKeyType`,
    `IdentityKeyMismatch` and `Config(_)` all fall to `handshake_failure` by default in every
    table, and nothing records whether that was chosen.
- Owner: `Error::alert(&self) -> AlertDescription` in `error.rs`, exhaustive (no `_` arm), so
  that adding a variant fails to compile. Engines that genuinely need a role difference should
  express it as a different `Error` variant, not as a different table. The
  `Engine12::alert_for` trait method (record12.rs:459) then goes away. Compare `81fc0c9`, which
  did the same for certificate policy.

### 2.2 The cipher-suite registry (five places)
- Question: which suites exist, which version and signature kind each belongs to, its hash and
  AEAD, and its name.
- Sites:
  - `crypto/suite.rs::SUPPORTED`: 1.3 params.
  - `conn/client12.rs:520 SUITES_12`: 1.2 params, owned by the *client* engine file and
    imported by the server and by `connection.rs::tls12_server_suites`.
  - `codec/primitives.rs`: the `CipherSuite::*` consts.
  - `connection.rs:2034 cipher_suite_name`: names.
  - `conn/client.rs:936 negotiated_cipher_suite_name`: a second name table.
- They already disagree: the `client.rs` table knows only 0x1301 and 0x1302, so ChaCha20 is
  "UNKNOWN" there. It is `dead_code`-expected today, so the wrong answer is unreachable, but
  the copy still exists.
- `SuiteParams{,12}::key_len` is a second answer to "what key length does this AEAD take",
  next to `AeadAlg`. `aead.key_len()` would derive it.
- `restriction_allows_tls13/12` live in `connection.rs` and are called by `config.rs`
  (`version_plan`). That is a dependency edge from config into the connection file, created
  only because the registry has no home.
- Owner: a single `tls/suites.rs` (or `crypto/suite.rs` grown into it): one `const` table of
  `Suite { id, name, version: V12|V13, hash, aead, sig_kind: Option<SigKind> }`, from which
  the 1.3 list, the 1.2 list, the name lookup and `restriction_allows(version)` all derive.

### 2.3 Which signature schemes a key can sign under
- Sites:
  - `signer.rs:282 LocalSigner::schemes`: a hard-coded RSA list of PSS-RSAE-SHA256 plus three
    PSS-PSS. RSAE-SHA384 and RSAE-SHA512 are *missing*, although the engine supports them.
  - `crypto/sign.rs:268 signature_scheme_for`: one scheme per non-RSA key.
  - `crypto/sign.rs:52 tls_signature_scheme_for_curve`.
  - `crypto/sign.rs:120 TLS12_RSA_SCHEME_PREFERENCE` / `tls12_rsa_scheme_for`.
  - `crypto/sign.rs:254 leaf_permits_scheme`.
  - `config.rs:801`: `validate`'s own list of acceptable ECDSA curves (P256/P384/P521), a third
    copy of "which curves have a scheme".
- The `LocalSigner` list and the engine's RSA preference already disagree (a LocalSigner RSA
  key never offers `rsa_pss_rsae_sha384/512`).
- Owner: `SigningKey::schemes(version, leaf_form) -> SchemeSet` in `crypto/sign.rs`, used by
  `LocalSigner`, by `validate` (non-empty means usable), and by both engines.

### 2.4 Whether a version supports external (suspended) signing
- Sites: `config.rs:1433 try_into_server_config_12` (`External` returns `None`, which
  `tls12_server_config` turns into `UnsupportedVersion`); `connection.rs:1175
  signature_request` / `provide_signature` (1.2 engines return `None` / `InappropriateState`);
  `ServerConnectionAuto::pending_signature` and `ClientConnectionAuto::pending_signature`
  (1.2 is `None`); and the auto-server's `tls12.map_err(|_| HandshakeFailure)` (connection.rs:475).
- On the client, a 1.2 engine with an `External` client cert is built through
  `client_cert_from_signing` (`ClientCertConfig::with_external`) with no refusal at config time.
  Whether that path fails loudly or stalls depends on `conn/client12.rs`. I did not trace it,
  so check it.
- Owner: a `SigningCapability` the `VersionPlan` computes in `validate`. A config with an
  external key and `min_version = 1.2` either narrows `usable` to 1.3 with a typed reason, or is
  refused. The engines should never be asked.

### 2.5 Whether a configuration is plain X.509 with no alternate trust inputs
- Sites: `prepare_client` (`x509`, `anonymous_client`, `own_verifier`; connection.rs:282-293)
  and `Config::validate`'s platform-conflict check (config.rs:816-825). Each enumerates its own
  subset of the same fields: cert-type prefs, raw public keys, external PSKs, verifier.
- Owner: `Config` methods `trust_inputs() -> TrustInputs` / `is_anonymous_client()`, or the
  `CertTypePreference::is_x509_only()` from 1.3, computed once and stored in `VersionPlan` (it
  is already cached per config).

### 2.6 Whether a server issues tickets
- Sites: `tls13_server_config` (`client_auth.is_none() && ticket_key`, connection.rs:2474),
  `tls12_server_config` (same expression, :2689), and `Config::has_ticket_key` (config.rs:729),
  which ignores `client_auth` and so already gives a different answer from both engine builders.
  The client side has its own mirror (`anonymous_client`).
- Owner: `ServerOpts::ticket_key()` that already folds in the client-auth rule, or a
  `TicketPolicy` computed in `validate`.

### 2.7 Empty group restriction
- `validate` refuses an empty `key_exchange_groups` (`ConfigError::NoGroups`).
  `tls13_client_config` (:2134) and `tls13_server_config` (:2510) check again and return
  `Error::HandshakeFailure`.
- `groups12` returns `HandshakeFailure` when a restriction has no 1.2 group (for example
  ML-KEM only). On a spanning server this then surfaces as "1.2 clients get
  `handshake_failure`", and on a pinned 1.2 config as a connect-time error that `validate`
  never reported.
- The re-checks are a deliberate belt-and-braces, but they answer with a different error type.
  The real gap is the 1.2-group case: `version_plan` should drop 1.2 from `usable` (as it does
  for suites) when the group restriction leaves no 1.2 group. Then one rule covers suites and
  groups, and `groups12` cannot fail.

### 2.8 Resumption lifetime cap by version
- `ResumptionSession::valid` (connection.rs:154) picks `SESSION_LIFETIME_MAX_12` or
  `TICKET_LIFETIME_MAX` by session kind. The engines (`conn/`) separately cap what they store
  and what they accept. The "age past which a session is dead" rule therefore lives in at
  least the client wrapper and each client engine.
- Owner: `ResumptionSessionKind::max_age()` next to `limits.rs`, consulted by both.

### 2.9 "Is this the start of TLS?"
- `Connection::feed` (connection.rs:1217-1228) and `peek_client_hello` (peek.rs:52) each test
  `ContentType::from_u8(first)` for `Unknown`. They agree today. One `codec::could_start_tls(u8)`
  makes them one decision.

### 2.10 Is the connection dead?
- Three latches answer it: `Connection::aborted` (which also doubles as the feed-in-progress
  failure latch, set to `true` before feeding and reset after), each engine's closed state (read
  through `handshake_failed`), and `TlsStream::failed`. `export_established` checks `aborted` and
  `active_sign`, and the engines check their own state.
- `abort_with_alert` returns early on `aborted` even when the abort came from a failed feed,
  which is right, but only because the two meanings share one bool.
- Owner: a `Lifecycle` enum on `Connection` (`Handshaking | Established | Closing | Failed(Error) |
  Aborted`), with the driver reading it rather than keeping its own `failed`.

### 2.11 Exporter context semantics
- "Empty context means no context on 1.2" is decided at three sites: `Connection::tls_exporter`,
  `ServerConnectionAuto::tls_exporter` and `ClientConnectionAuto::tls_exporter`. They agree. It
  disappears if dispatch is unified (3.1).

---

## 3. Structure

### 3.1 Replace the hand-rolled six-way dispatch with an engine trait (big rewrite, worth it)
- `Engine` has six variants. `ServerConnectionAuto` and `ClientConnectionAuto` each have a
  second two-way dispatch. Of `connection.rs`'s first 2,000 lines, roughly 1,200 are `match`
  arms forwarding the same call. Every new accessor costs about 10 arms, and every
  version-specific rule (early data, external signing, exporter context, `negotiated_version`)
  is restated in each wrapper (see 2.4 and 2.11).
- Target shape: a crate-internal `trait SessionEngine` (read/process/write/send/recv/close/abort/
  status/negotiated()/pending_signature...), implemented by the four engines in `conn/`. Then:
  - `Connection { engine: EngineSlot, lifecycle, signer: SignBroker, capture }`, where
    `EngineSlot = Pending(VersionSelector) | Live(Box<dyn SessionEngine>)`;
  - the client and server auto front ends become one `VersionSelector` (buffer, decide, build,
    replay), and the "decide" step is the only part that differs by role;
  - negotiated parameters become one `Negotiated { version, suite, group, alpn, scheme, ... }`
    struct the engine fills in once, rather than 15 accessors each with six arms.
- This mirrors `ed029df` (one record layer, typestate), applied one level up.

### 3.2 Split `connection.rs` by job
- Its jobs: (a) the public `Connection` facade; (b) `Config` translation into four engine configs
  (`tls13_client_config`, `tls12_client_config`, `tls13_server_config`, `tls12_server_config`,
  about 650 lines); (c) the resumption-evidence policy (`ResumptionSession`, `Evidence`,
  `Capture`, `prepare_client`); (d) the `Platform` verifier adaptor; (e) the suite name table and
  restriction predicates; (f) about 2,800 lines of tests.
- Proposal: `connection/{mod.rs, select.rs (version selector), translate.rs, resumption.rs}`.
  Move the `Platform` adaptor to `pki/` (it classifies certificate failures and calls
  `pki::platform_leaf` and `is_self_signed`: it is trust policy, not session plumbing). The
  suite helpers go to the registry (2.2).
- In the translators, about 60% of each body is identical (alpn, crls, verification time,
  signature policy, cert-type prefs, RPK lists, key log, clock, verifier). The
  `opts.rs` destructure-everything guard is a good drift alarm, but it guards four
  hand-maintained copies. Better: a shared `EngineCommon` struct (built once per `Config`,
  holding exactly those fields) that every engine config *embeds*. Each translator then only
  writes its version-specific fields, and the `let _ = (...)` inert lists shrink to the genuinely
  version-specific options. This is the `be5b631` move for config.

### 3.3 Ownership edges pointing the wrong way
- `config.rs` calls `connection::restriction_allows_tls12/13`, so config depends on the
  connection file (fixed by 2.2).
- `SUITES_12` lives in `conn/client12.rs` and is imported by the server and by `connection.rs`.
  It belongs in `crypto/suite.rs`.
- `SigningKey::to_server_key_13` / `try_into_server_config_12` live in `config.rs` but construct
  `conn::` types. That is translation, so it belongs with 3.2(b).
- `opts.rs` imports `connection::ResumptionSession`, so the option groups depend on the
  connection facade. A `resumption.rs` module fixes it.
- `ResumptionSession::valid` calls `pki::verify_chain_with_crls_verified`, `verify_hostname` and
  `check_stapled_ocsp_for_issuer` directly, re-implementing a slice of the engines' verification
  sequence (chain, then name, then staple). It is a second copy of "what does verification
  consist of". Owner: a `pki::verify_server(config, chain, name, staple, time)` that the engines
  and resumption both call. Out of scope, but the duplicate lives here.

### 3.4 Drivers
- `stream.rs` and `stream/asynchronous.rs` share `TlsStream`, with the async-only `written`
  cursor behind `cfg`. The sync path writes with `write_all` and keeps no cursor, so
  `into_parts`' "queued" check is meaningful only under the async features (it is `false`
  otherwise). A single `WireQueue { buf, written }` type for both drivers would make that one
  rule.
- Signer readiness capability is decided per driver: sync waits on `Readiness`, async refuses it
  with `Unsupported` (asynchronous.rs:223, :256). It is not surfaced in the type system or on
  `Config` (`has_handshake_signer` says nothing about readiness). A caller learns it only at
  handshake time.
- The async driver runs its own process-global timer thread (`TIMERS`) and one OS thread per
  blocking-verifier handshake (`Worker::new` per handshake). That is not a defect, but it is
  policy that belongs behind one `Reactorless` helper with tests, not inline in the driver file.
- `MAX_PLAINTEXT_FRAGMENT` is used as both the read-buffer size and the write chunk. The feed
  chunk size `32768` (connection.rs:1233) is a bare literal, even though `limits.rs` is documented
  as the home of every bound.

### 3.5 Public surface (`lib.rs` and `tls/mod.rs`)
- `tls::` exports `HashAlg` from `crypto` (only so that `ExternalPsk::with_hash` can be typed),
  `ReplayWindow` from `conn`, and both `HandshakeStatus` and `Step`.
- `peek_client_hello` is public, while its incremental counterpart `ClientHelloPeeker` is
  crate-private. A virtual-hosting caller re-parses from offset 0 on every read: the quadratic
  case the peeker's doc warns about. Either export the peeker or make `peek_client_hello` take
  one.
- `AlertDescription` is a closed enum, so `UNKNOWN_CA`, `ACCESS_DENIED`, `CERTIFICATE_REVOKED`
  and `INAPPROPRIATE_FALLBACK` are `Unknown(n)` consts. `Platform::check` then compares
  `alert == UNKNOWN_CA`, which works only because `from_u8(48)` happens to produce
  `Unknown(48)`. If someone later adds a real `UnknownCa` variant, `from_u8` starts returning
  that variant and every comparison against the `Unknown(48)` const silently stops matching.
  Pre-1.0, make it `#[non_exhaustive]` and give these real variants now.

### 3.6 Test layout
- `connection.rs` carries about 2,800 lines of cross-engine interop tests (auto client against
  1.2 server, RPK, PSK, signer device, close_notify). `tests_options.rs` and
  `tests_handover.rs` sit beside it as siblings. The split follows when files grew, not the
  design. Proposal: `tls/tests/{versions.rs, resumption.rs, signing.rs, alerts.rs, options.rs,
  handover.rs}` over a shared `pair` harness (`drive_pair`, `try_drive_pair`,
  `drive_until_error` and `drive_and_exchange` are each defined locally in more than one place).
- `cipher_suite_name_table` tests one copy of a duplicated table (2.2). That is the "pairwise
  test keeps a copy honest" pattern, and it disappears with the registry.

---

## 4. Other things noticed

- `Error::PeerMisbehaved` is documented as "a signature failed to verify", but `limits.rs` says
  the KeyUpdate flood guard fails with it, and every alert table maps it to `illegal_parameter`.
  The documented meaning is too narrow. A flood should not report as a bad signature.
- `Error::is_certificate_error` includes `PathLimit`, but its doc list does not.
- `prepare_client` keeps an empty `server_name` as `Some("")` when verification is on, and
  `resolve_server_name` then errors. That is correct, but it is decided twice, once for each
  engine build (`build_tls13_client`, `Downgrade`), with `resolve_server_name` called separately
  each time.
- `ServerConnectionAuto::try_resolve` turns *any* 1.2 config error into `HandshakeFailure`, and
  a 1.3 config error propagates as itself. These are asymmetric typed outcomes for the same
  situation.
- `TlsStream::check` reports `BrokenPipe` for a poisoned stream, and the first error is lost
  (1.8).
- `connector.rs` strips `[...]` from IPv6 hosts and passes the literal as a server name. Whether
  `pki::reference_name` accepts an IP literal as a reference identity, and so whether SNI is
  suppressed per RFC 6066, is decided outside this file. Worth a test that an IPv6 literal sends
  no SNI.
- `LocalSigner::start_sign` uses `OsRng` directly, bypassing the configured `EntropySource`.
  `drive` always calls `start_sign_with_entropy`, so this matters only for direct callers, but it
  is a second answer to "where randomness comes from".
