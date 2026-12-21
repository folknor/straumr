# Consolidations from the design hunt

Each entry is one domain question that more than one site answers
independently. The unit of an entry is the question: every site that answers it
belongs here, along with where the hunters think the single owner should live.
These are hunter readings and may be wrong. Where a scattered decision has
already produced a defect, the whole account lives in `bugs.md` instead.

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

## CON-001 - Which trust configuration a resumption ticket is bound to

Reported by the tls-handshake hunter, who tags it security-critical.

Sites: `tls/conn/server.rs:3569 ServerConnection::ticket_seal_key` and
`tls/conn/server12.rs:1276 ServerConnection12::ticket_seal_key`. The bodies are
identical apart from the domain-separator string: an HMAC over client-auth
presence, `required`, anchor identities, distrust identities and CRL digests.

They do not disagree today. But an input added to one copy (a new revocation
source, for example) and left out of the other would be a cross-listener
authentication bypass on that version only, and no test would notice.

Owner proposed: one `fn ticket_binding_key(ticket_key, client_auth, crls,
label) -> TicketKey` next to `ClientAuthPolicy`. Better, a `TicketSealer` built
once per `ServerConfig`. The key is a pure function of `ServerConfig`, yet
today an HMAC over the whole trust store and the CRL digests runs on every
connection, so caching it there is also a performance win.

## CON-002 - May a ticket's recorded client leaf still stand in for client auth?

Reported by the tls-handshake hunter.

Sites: `tls/conn/server.rs:3622 resumable_client_leaf` ("Mirrors the TLS 1.2
engine's try_resume") and `tls/conn/server12.rs:1364-1397`, inline in
`try_resume`. They share the validity-or-raw-key discrimination and the
`verification_time.unwrap_or(now)` choice. The "required and no leaf, so refuse"
check is inline in 1.2 (`server12.rs:1354`), and in 1.3 it sits in
`try_accept_psk`.

No disagreement was found in the leaf check itself. The surrounding conditions
are composed separately in each engine.

Owner proposed: `ResumedClientIdentity::still_acceptable(&ClientAuthPolicy,
&allowlist, now)` in one shared server-resumption module (see the resumption
module entry in `structural.md`).

## CON-003 - The ticket clock, and when tickets and 0-RTT are available

Reported by the tls-handshake hunter.

Sites: `tls/conn/server.rs:3532-3554` (`ticket_now`, `ticket_clock`,
`tickets_available`, `early_data_available`) and
`tls/conn/server12.rs:1254-1262`.

They already disagree, slightly. The 1.3 path has a `test_ticket_time` override
and also tells whether the clock is "live" (a pinned `verification_time` turns
0-RTT off). The 1.2 path does neither. Both treat `0` as "no clock" through a
bare `filter(|t| *t != 0)`, so "zero means absent" is written twice.

Owner proposed: a `TicketClock` type (`Option<UnixSeconds>` plus `pinned:
bool`), derived once from `Clock` and the config.

## CON-004 - May this stored session be offered, and when is it too old?

Reported by both the tls-handshake and tls-session hunters.

Sites:
- `tls/conn/client.rs:1277-1299`, inline in `new_with_offer_inner`.
- `tls/conn/client12.rs:424 StoredSession12::usable_for`, whose doc says
  "Mirrors the TLS 1.3 scoping".
- `tls/connection.rs:154 ResumptionSession::valid`, which picks
  `SESSION_LIFETIME_MAX_12` or `TICKET_LIFETIME_MAX` by session kind. The
  engines separately cap what they store and what they accept.

The 1.2 and 1.3 copies disagree on three points:
- `lifetime_seconds == 0`: the 1.2 copy reads it as "no hint, no client-side
  expiry", capped at `SESSION_LIFETIME_MAX_12`. The 1.3 copy computes
  `age >= min(0, MAX)`, so the session is always expired. Both are defensible
  per RFC, but nothing forces the choice to be made consciously.
- An empty ticket is refused by the 1.2 copy only.
- The 1.2 copy also requires `ems_used`.

Name matching, the verification mode and the ticket length cap are spelled the
same way in both.

Owners proposed:
- handshake hunter: a `SessionScope { server_name: ServerName, verified:
  Verified }` stored inside both session types, with one `fn offerable(&self,
  target, now, lifetime_rule)`. The version-specific parts (lifetime meaning,
  EMS) become explicit parameters rather than silent forks.
- session hunter: `ResumptionSessionKind::max_age()` next to `limits.rs`,
  consulted by the wrapper and the engines.

## CON-005 - Alert body parsing and what an inbound alert means

Reported by the tls-handshake hunter.

Sites: `tls/conn/common.rs:1024 parse_alert` (1.3) and
`tls/conn/record12.rs:369 parse_alert` (1.2). The inbound policy lives in
`client.rs:2018-2044`, `server.rs:1606-1632` and `record12.rs:drain`
(521-549).

They already disagree:
- The 1.3 parser accepts any level byte (`0`, `7`, ...) as a warning. The 1.2
  parser rejects levels other than 1 or 2 with `decode_error`.
- On benign alerts, 1.2 lets `user_canceled` and `no_renegotiation` continue
  only at warning level, and 1.3 lets `user_canceled` continue at any level.
  That matches RFC 8446 §6, where the level is ignored, but it is a separately
  written rule.
- Outbound alerts are built as raw `[2, desc]` or `[1, desc]` byte pairs in
  `common.rs:567,575` and `record12.rs:197,214,466`.

Owner proposed: an `AlertLevel` enum and one `Alert::decode` in codec, plus one
`InboundAlertPolicy { version }` that answers continue, graceful close or fatal.
Both drivers call it.

## CON-006 - Certificate message parsing: three parsers, two answers for an empty certificate

Reported by the tls-handshake hunter.

Sites:
- `tls/conn/client.rs:3757 parse_certificate_list`, returning `(der, exts)`.
- `tls/conn/server.rs:3408 parse_certificate_list`, which refuses any
  extension with `UnsupportedExtension`.
- `tls/conn/client12.rs:2376 parse_certificate_list_12`.

The entry cap is reached three ways: `client.rs` re-exports
`pki::MAX_CERTIFICATE_ENTRIES`, `server.rs` reaches it through
`super::client::`, and `client12.rs` reads `pki::` directly.

They disagree: a zero-length certificate is `Error::Decode` (`decode_error`) in
1.3 and `Error::BadCertificate` (`bad_certificate`) in 1.2.

Owner proposed: one codec-level `CertificateList::decode(version,
role_policy)` returning typed entries, with the per-entry extension policy as a
parameter.

## CON-007 - Which key-exchange groups are supported, and what an empty restriction means

Reported by both the tls-handshake and tls-session hunters.

Sites:
- `tls/conn/client.rs:588 DEFAULT_GROUPS` and `:606 SUPPORTED_GROUPS`, two
  identical four-element arrays. The doc also ties `DEFAULT_GROUPS` to the
  order of `NamedGroup::ALL`.
- `tls/conn/server.rs:2672 implements_group`.
- The 1.2 `GROUPS_12`.
- `validate` refuses an empty `key_exchange_groups` (`ConfigError::NoGroups`).
  `tls13_client_config` (`connection.rs:2134`) and `tls13_server_config`
  (`:2510`) check again and return `Error::HandshakeFailure`.
- `groups12` returns `HandshakeFailure` when a restriction leaves no 1.2 group
  (for example, ML-KEM only).

The re-checks are a deliberate belt-and-braces, but they answer with a
different error type. The session hunter sees the real gap in the 1.2-group
case. On a spanning server it surfaces as "1.2 clients get `handshake_failure`",
and on a pinned 1.2 config as a connect-time error that `validate` never
reported.

Owners proposed: a `const fn NamedGroup::tls13_implemented(self)`, or one table
of group capabilities that every list derives from (handshake hunter).
`version_plan` drops 1.2 from `usable` when the group restriction leaves no 1.2
group, as it already does for suites, so that one rule covers suites and groups
and `groups12` cannot fail (session hunter).

## CON-008 - The cipher-suite registry lives in five places

Reported by the tls-session, tls-handshake and tls-crypto-sym hunters.

The question: which suites exist, which version and signature kind each
belongs to, its hash and AEAD, its key length, and its name.

Sites:
- `tls/crypto/suite.rs::SUPPORTED`: the 1.3 parameters.
- `tls/conn/client12.rs:520 SUITES_12` (with `lookup_suite_12`, `SigKind`,
  `GROUPS_12` and `peer_uncompressed_point`): the 1.2 parameters, owned by the
  client engine file. They are imported by the server, by `record12.rs` and by
  `connection.rs::tls12_server_suites`, so the server depends on the client.
- `tls/codec/primitives.rs`: the `CipherSuite::*` consts.
- `tls/connection.rs:2034 cipher_suite_name`: names.
- `tls/conn/client.rs:936 negotiated_cipher_suite_name`: a second name table
  that knows only 0x1301 and 0x1302, so ChaCha20 is "UNKNOWN" there. It is
  `dead_code`-expected, so the wrong answer is unreachable, but the copy
  exists. The `cipher_suite_name_table` test checks one copy of the duplicated
  table.
- `SuiteParams::key_len` (`tls/crypto/suite.rs:28`) and six more `key_len`
  fields in `client12.rs:520-563` restate a pure function of `AeadAlg`, and
  nothing checks that they agree. `tls/crypto/aead.rs:61-84 from_key` slices
  per `alg`, and the `aead12.rs` test tables (`519-521, 543-544, 724-726`)
  restate it again.
- `restriction_allows_tls13/12` live in `connection.rs` and are called by
  `config.rs` (`version_plan`). That edge from config into the connection file
  exists only because the registry has no home.

Owner proposed: a single `tls/suites.rs`, or `crypto/suite.rs` grown into it:
one `const` table of `Suite { id, name, version: V12|V13, hash, aead, sig_kind:
Option<SigKind> }`. The 1.3 list, the 1.2 list, the name lookup and
`restriction_allows(version)` all derive from it. `AeadAlg::KEY_LEN` lives in
the cipher layer and the `key_len` fields go. The public `CipherSuite` type is
in `types.md`.

## CON-009 - Whether a version supports external (suspended) signing

Reported by the tls-session hunter.

Sites:
- `config.rs:1433 try_into_server_config_12`: `External` returns `None`,
  which `tls12_server_config` turns into `UnsupportedVersion`.
- `connection.rs:1175 signature_request` / `provide_signature`: the 1.2
  engines return `None` or `InappropriateState`.
- `ServerConnectionAuto::pending_signature` and
  `ClientConnectionAuto::pending_signature`: 1.2 is `None`.
- The auto server's `tls12.map_err(|_| HandshakeFailure)`
  (`connection.rs:475`).
- On the client, a 1.2 engine with an `External` client certificate is built
  through `client_cert_from_signing` (`ClientCertConfig::with_external`) with
  no refusal at config time. Whether that path fails loudly or stalls depends
  on `conn/client12.rs`. The hunter did not trace it and asks for it to be
  checked.

Owner proposed: a `SigningCapability` that the `VersionPlan` computes in
`validate`. A config with an external key and `min_version = 1.2` either
narrows `usable` to 1.3 with a typed reason, or is refused. The engines are
never asked.

## CON-010 - Whether a configuration is plain X.509 with no alternate trust inputs

Reported by the tls-session hunter.

Sites: `prepare_client` (`x509`, `anonymous_client`, `own_verifier`;
`connection.rs:282-293`) and `Config::validate`'s platform-conflict check
(`config.rs:816-825`). Each enumerates its own subset of the same fields:
cert-type preferences, raw public keys, external PSKs and the verifier.

Owner proposed: `Config` methods `trust_inputs() -> TrustInputs` and
`is_anonymous_client()`, or `CertTypePreference::is_x509_only()`, computed once
and stored in `VersionPlan` (which is already cached per config).

## CON-011 - Whether a server issues tickets

Reported by the tls-session hunter.

Sites: `tls13_server_config` (`client_auth.is_none() && ticket_key`,
`connection.rs:2474`), `tls12_server_config` (the same expression, `:2689`),
and `Config::has_ticket_key` (`config.rs:729`). The last ignores `client_auth`,
so it already answers differently from both engine builders. The client side
has its own mirror (`anonymous_client`).

Owner proposed: a `ServerOpts::ticket_key()` that folds in the client-auth
rule, or a `TicketPolicy` computed in `validate`.

## CON-012 - "Could this byte start a TLS record?"

Reported by the tls-session hunter.

`Connection::feed` (`connection.rs:1217-1228`) and `peek_client_hello`
(`peek.rs:52`) each test `ContentType::from_u8(first)` for `Unknown`. They
agree today. Owner proposed: one `codec::could_start_tls(u8)`.

## CON-013 - What server-certificate verification consists of: resumption re-implements it

Reported by the tls-session hunter.

`ResumptionSession::valid` calls `pki::verify_chain_with_crls_verified`,
`verify_hostname` and `check_stapled_ocsp_for_issuer` directly. It
re-implements a slice of the engines' verification sequence (chain, then name,
then staple) and re-parses `chain.first()` from DER on every resumption.

Owner proposed: a `pki::verify_server(config, chain, name, staple, time)`
called by both the engines and resumption.

## CON-014 - "May this certificate issue certificates?"

Reported by the tls-pki hunter.

Sites:
1. `store::anchor_ca` and `anchor_may_issue` (bottom of `tls/pki/store.rs`),
   used for anchors.
2. `system/mod.rs::Extra::parse`, the `cfg(any(windows, test))` branch, which
   calls (1).
3. `system/mod.rs::Extra::parse`, the `cfg(all(target_os = "macos",
   not(test)))` branch, which re-implements (1) inline. It agrees with (1)
   today, but it is compiled only on macOS non-test builds, so no test anywhere
   exercises it: the test build takes branch (2). The hunter calls this the
   textbook drift case.
4. `Search::candidate` for non-leaf candidates (`search.rs:121-129`): `ca &&
   keyCertSign-if-present`. v1/v2 certificates are treated as non-CA here but
   as may-issue at (1).
5. `enforce_constraints` (`verify.rs:551-567`) re-checks the same CA and
   keyCertSign rule on the closed path. This is a deliberate re-check of (4).
6. `check_leaf_profile` (`verify.rs:1321`): a leaf that is not a CA but has
   keyCertSign is refused.
7. `x509/ocsp.rs:662-689`: a delegated responder must have no keyCertSign and
   must not be `CA:TRUE`.

The anchor-or-pin rule also exists three times: `RootCertStore`, Windows
`verdict`'s `e.issues || report.length == 1`, and macOS's `!extra.issues &&
!leaf_anchor`.

Owner proposed: one `CaStatus` / `IssuingAuthority` predicate on the parsed
certificate (see `types.md`), with a role parameter (anchor, in-path CA, leaf,
OCSP responder). Delete branch (3) and call the shared function on every
platform. `Extra.issues` is computed by the shared predicate, and the pin
semantics are stated once.

## CON-015 - "Does this certificate permit purpose P?" (EKU)

Reported by the tls-pki hunter.

Sites: the `enforce_constraints` CA branch (accepts anyEKU), its leaf branch
(does not accept anyEKU), `enforce_anchor_constraints` (accepts anyEKU), and
`x509/ocsp.rs:677` (OCSPSigning, no anyEKU). The `ChainPurpose -> OID` mapping
is written out twice (`verify.rs:534` and `:645`). `ANY_EXTENDED_KEY_USAGE` is a
local const in `verify.rs:512`, not in `oid`.

They agree today. Accepting anyEKU on CAs but not on leaves is a deliberate
policy that lives in nobody's type.

Owner proposed: `ChainPurpose::required_eku()` plus
`ExtendedKeyUsage::permits(purpose, Role)`.

## CON-016 - "Is a dated object current at `now`?"

Reported by the tls-pki hunter.

Sites:
1. `Validity::accepts` (`x509/time.rs:353`): `nb <= now <= na`, inclusive at
   both ends, compared by components.
2. CRL currency in `check_revocation` (`verify.rs:445-457`) reuses (1) via the
   hack `Validity::new(this_update, n.clone())` when nextUpdate is absent, so
   it is inclusive at `nextUpdate`.
3. x509 OCSP freshness (`x509/ocsp.rs:720-756`): `thisUpdate <= now <
   nextUpdate`, exclusive at nextUpdate, compared in unix seconds through
   `to_unix_checked`, with an optional `max_age`.
4. OCSP responder certificate validity uses (1).
5. macOS leaf-as-anchor validity uses (1) (`system/macos.rs:184`). Windows
   defers to CryptoAPI.
6. `decode_checked` checks "notBefore <= notAfter" via
   `valid.accepts(&valid.not_before)` (`x509/cert.rs:466`).

They disagree: a CRL and an OCSP response with the same `nextUpdate` disagree
at that exact second, and CRLs have no max-age at all.

Owner proposed: one `Freshness`/`Window` type in `x509::time`
(`Window::{closed(a, b), open_end(a), until(a, max_age)}`) with a single
`contains(now)`. The CRL and OCSP paths then state which window they use.

## CON-017 - "Was the OCSP response signed by the issuer or by a delegated responder?"

Reported by the tls-pki hunter.

`x509/ocsp.rs::check_for_cert_with_issuer_info` decides it (it tries the
issuer key, then the responder) and returns only the status.
`tls/pki/ocsp.rs:111` re-decides it by verifying the response signature under
the issuer key a second time, purely to learn which branch was taken, so that it
can then apply distrust and revocation to the responder. That costs a duplicate
public-key verification per staple. The responder's
revocation check also gets a fresh `Work::default()` (`tls/pki/ocsp.rs:131`): a
second, separate budget outside the verification's own.

The x509-side responder policy (EKU, keyUsage, CA:FALSE, validity,
CertProfile) and the pki-side distrust and revocation for the same responder
sit in different layers. That split is what forces the re-decision (see the
dependency-edge entry in `structural.md`).

Owner proposed: the x509 check returns `VerifiedStaple { status, signer:
Signer::Issuer | Signer::Delegated(Certificate) }`, and the TLS layer matches on
`signer`.

## CON-018 - Path and chain limits are still scattered

Reported by the tls-pki hunter.

Sites:
- `PathBudget::default()` (`tls/pki/mod.rs`): signatures 64, expansions 512,
  closures 32, depth 10, policy_nodes 1000.
- `check_chain_size`: entries 64 (`MAX_CERTIFICATE_ENTRIES`), 128 KiB per
  certificate, 512 KiB per chain. The constants are function-local.
- The name-constraint comparisons cap: a literal `100_000` inline in
  `enforce_name_constraints` (`verify.rs:750`), not in `PathBudget`, even
  though it lives on `Work`.
- `MAX_RDN_ATTRS = 8` (`verify.rs:1203`), the policy-extension entry caps in
  x509, and the `CrlStore` doc's "64 KiB extension / 128 KiB handshake
  message" prose that justifies not capping.
- Windows and macOS call `check_chain_size` themselves (`system/decide.rs`,
  `system/macos.rs:125`).

`81fc0c9` consolidated the peer limits, and these verifier limits are what
remains. Owner proposed: one `VerifyLimits` struct (every field, including
comparisons and RDN attributes) that `Work` carries and the platform verifiers
read.

## CON-019 - Which signature-policy question: CertificateVerify or chain

Reported by the tls-pki hunter.

`permits`, `permits_certificate` and `advertises(scheme, certificate)` each
answer part of it. The sha512-PKCS#1 exception is coded three times: the
`chain_sha512_rsa` flag, the id string `"rsa-pkcs1-sha512"`, and the `0x0601`
code point. `SignaturePolicy::is_modern` re-derives "equals `modern()`" by an
order-sensitive field compare, so a new field added to the struct and forgotten
there gives a silent false.

Owner proposed: a `Use::{Handshake, Chain}` parameter on a single `permits`,
and `#[derive(PartialEq)]` over a canonical (sorted) permitted set.

## CON-020 - The CA-leaf exact-anchor rule is split between the leaf profile and closure

Reported by the tls-pki hunter.

`check_leaf_profile` runs in `Search::candidate` for the leaf and again via
`platform_leaf` for platform verifiers. That part is fine, since it is one
function. But `close()` re-decides the CA-leaf rule (`search.rs:300-309`: "pinned
or leaf is CA, so it must be the exact anchor"), which `check_leaf_profile(..,
allow_exact_ca_anchor = true)` defers to it. The bool parameter is the seam
where one decision was split in two.

Owner proposed: make the decision once, at closure, with a typed `LeafKind::{
EndEntity, ExactAnchor}`.

## CON-021 - Where the revocation-applicability rule lives

Reported by the tls-pki hunter.

`check_revocation` decides "issuer lacks cRLSign, so undetermined". The x509
CRL parser separately refuses delta and IDP CRLs at add time, and the store
doc restates the opt-in rule. The hunter finds this acceptable, but proposes
that `CrlStore` expose `coverage(issuer) -> Coverage::{NotRequested,
Lists(..)}`, so the rule lives with the store rather than in `verify.rs` prose.

## CON-022 - "Is this exactly the anchor certificate?" has two identity notions

Reported by the tls-pki hunter.

`TrustAnchor` stores `pinned: Option<Vec<u8>>` (the whole certificate DER)
next to `cert_sha256`. Pin matching compares DER, while `close()` compares
`cert_sha256` with `top.cert.sha256_thumbprint()`, which hashes again. Owner
proposed: pick the fingerprint and drop the DER copy.

## CON-023 - Curve facts and the curve backend are restated outside `CurveId`

Reported by the tls-crypto-asym hunter.

| Question | Sites |
|---|---|
| Order bits | `ec/registry.rs:92-98` (`curve_order_bits`, with a pairwise test at `:451`); `tls/pki/verify.rs:120-124` (repeats the literals, `_ => 0`) |
| Widest order length | `ec/boxed.rs:665 MAX_ORDER_LEN = 66` (pairwise test at `:670`). The comment claims "curve parameters are not `const`", but `CurveId::params()` is a `const fn` (`ec/curves.rs:35`) and contains `order_len`, so this can be a `const` fold over `ALL` |
| Field and order byte lengths | `Params.field_len`/`order_len` literals (`curves.rs:44-83`), checked against `p`/`n` by a test |
| Natural hash for a curve | `x509/signer.rs:181-183` (OID) and `:215-217` (sign); `tls/crypto/sign.rs:301-302` and `:377-378`; `tls/conn/server12.rs:1813-1814` |
| Curve → TLS scheme | `tls/crypto/sign.rs:54-56`; the `strict_ecdsa_entry!` table in `ec/registry.rs:316-339` |
| Curve → TLS NamedGroup | `tls/conn/client12.rs:613-615`, where P-521 is the magic `NamedGroup(25)` |
| Curve → OID | `curves.rs:119-126`, which is the owner |

None disagree yet.

The arithmetic backend is also chosen per operation. `ec/boxed.rs` asks
`curve.id() == Some(P256)` independently in `derive_public_key` (`:374`),
`verify_prehash` (`:473`), `sign_prehash_inner` (`:609`) and `diffie_hellman`
(`:1156`). A fifth operation added later would silently take the generic path
for P-256. Separately, `CurveId::curve()` (`curves.rs:91`) returns the generic
`Engine` for P-256, so "the P-256 engine" means two different objects depending
on the entry point.

The explicit-parameter path (`match_named`, `boxed_curve.rs:121-142`) compares
freshly built `BoxedUint`s for every curve on every call, where comparing
`params()` hex would do. The hunter calls this minor.

Owner proposed: `CurveId`, or a `const CurveInfo` table indexed by it, owning
`order_bits`, `order_len`, `field_len`, `oid`, `named_group`, `natural_hash:
HashId` and `tls_scheme`. All of these are `const`, so every pairwise test
becomes a `const` assertion or disappears. Add one `sign_with_natural_hash(&key,
msg)`. `CurveId::curve()` returns the dispatching backend. See the `CurveArith`
and `BoxedCurve` entries in `structural.md` and `types.md`.

## CON-024 - "May this kernel run on this CPU?" is answered per module, as a bool

Reported by both the tls-crypto-asym and tls-crypto-sym hunters. The sym
hunter tags it a hazard.

Sites:
- `cipher/clmul.rs:27` (`pclmulqdq && sse2 && ssse3`, test-only on x86) and
  `:32` (aarch64 `aes && neon`).
- `cipher/aes/wide_x86.rs:57 detect()` (`sse2 && ssse3 && aes && pclmulqdq`,
  then `avx2 && vaes && vpclmulqdq`, then `avx512f && avx512bw`).
- `aes/mod.rs:38 detect_backend` (`aes` only).
- `gcm.rs:71 hw_aes_available`, which exists only to distrust the
  `BlockCipher` hook.
- `chacha20.rs:310` (avx512f), `:552` (avx2), `:778` and `:923` (neon).
- `poly1305.rs:686` (avx512ifma), `:1067` (avx2), and `stitch_ready` (`:130`).
- `sha512.rs:396 x86_backend` (`avx2 && bmi1 && bmi2`, then `avx512vl`),
  copied by hand into the test at `sha512.rs:916,921`.
- `sha_hw.rs:24,29,72,98,102`. `sha1_supported` and `sha256_supported` are the
  same predicate, "spelled out separately because the SHA-1 dispatch is a
  different call site" (`sha_hw.rs:96`).
- `keccak_x4.rs:24,47`.
- `bignum::ifma::supported()` checks `avx512ifma` (`bignum/ifma.rs:75`), and
  its kernels declare `avx512f` or `avx512f,avx512ifma` (`:311-679`).
  `ifma::run` and `pow_public_u64` then `assert!(supported())` (`:261`,
  `:303`), and `boxed_montgomery.rs:158,177` re-ask. This pair is correct only
  because `cpu.rs:146-149` deliberately forces `avx512ifma ⇒ avx512f`.
- `curve25519::ifma::supported()` checks `avx512ifma && avx512vl`
  (`ec/curve25519/ifma.rs:64-74`), and its kernels declare
  `avx512f,avx512vl,avx512ifma`.

The `#[target_feature]` strings on the kernels (`wide_x86.rs:1267-1277`,
`sha_hw.rs:155`, ...) are a third, textual copy of each predicate, and nothing
ties them to the `cpu::` conjunctions.

Disagreements already visible:
- On x86 there are two answers to "can GHASH use the carry-less multiplier".
  `clmul::supported()` says yes on a CPU with PCLMULQDQ but no AES-NI, but `Gcm`
  uses `wide_x86::tier()`, which requires AES-NI, so that host gets software
  GHASH.
- The AES backend is fixed at `Aes*::new` (`aes/mod.rs:399`), while
  `encrypt_blocks` and the CBC hooks re-probe `wide_x86::tier()` on every call
  (`aes/mod.rs:92,108,464,475`), and `Gcm` caches its tier at construction. In
  tests, `test_cap::with` is thread-local and read per call. So a `Gcm` built
  outside a cap but used inside one runs a GHASH tier different from its AES
  tier. That is harmless today, since both are verified.
- `TestProfile::SandyBridge` in `cpu.rs` masks `avx2`, `sha`, `bmi1` and
  `bmi2` but leaves `fma` and `f16c` set, which real Sandy Bridge lacks. The
  `build_stays_within_sandy_bridge` list (`cpu.rs:56-65`) does include `fma`.
  That is two lists answering "what does Sandy Bridge lack". It is cosmetic
  today, because nothing consumes those flags except the `avx512f` chain, which
  `avx2=false` already kills.

The only proof token, `wide_x86::Tier` (`wide_x86.rs:49`), is a plain enum that
any crate code can write. So each of the five dispatchers re-runs `detect()` and
compares `t as u8 <= max as u8` (`wide_x86.rs:1305,1324,1336,1353,1383`).

Owner proposed: `cpu.rs`. One `Caps` struct computed once, plus zero-sized
tokens with private constructors (`AesClmul`, `WideAes(Tier)`, `Avx2`,
`Avx512Ifma`, `Ifma52`, `ShaNi`, `ArmAes`, ...). Each token's constructor is the
single conjunction, written against a `const FEATURES: &str` that the kernel's
doc and `debug_assert` refer to. Each kernel's safe wrapper takes its token by
value, and the token can be cached (in `IfmaModulus`, for example). `Tier` gets
a private field so it is a real witness. The test masking (`TestProfile`,
`test_cap`) moves onto the same struct; today it is split between `cpu.rs` (the
env profile) and `wide_x86::test_cap` (a thread-local tier cap that, per the
comment at `wide_x86.rs:86`, covers only AES and GHASH). That gives one "run
this test at every capability level" harness for all kernels (see the test
entry in `structural.md`). The sym hunter also suggests the TLS 1.2 suite order
take its preference from the same owner (see `performance.md`).

## CON-025 - RFC 6979, `bits2int` and the ECDSA equations exist twice; HMAC-DRBG three times

Reported by both the tls-crypto-asym and tls-crypto-sym hunters.

Sites:
- Generic: `ec/boxed.rs:112-223` (`bits2int`, `generate_k`; the HMAC-DRBG
  K/V update at `:177-213`), with the sign and verify equations at `:617-658`
  and `:490-515`.
- P-256: `ec/ecdsa.rs:16-90` (`bits2int`, `in_range`, `generate_k` over
  `Uint<4>`; the K/V update at `:43-81`), with the sign and verify equations
  again in `ec/boxed.rs::fixed` (`:306-369`).
- The real `rng/hmac_drbg.rs:112-149` (cached-key `rekey`/`update`), plus two
  test oracles in `hmac_drbg.rs:312-361` and `:479-511` that test the same
  property.

Each copy is separately responsible for its `r == 0` / `s == 0` handling, its
nonce retry loop, and how K and V are initialised, updated and wiped. They are
held together by the RFC 6979 KAT vectors only. The EC copies re-key `Hmac::new`
on every HMAC, the slow path that `hmac_drbg.rs` was rewritten to avoid.

Owner proposed: RFC 6979 §3.2 is HMAC_DRBG instantiate, generate, and update on
retry. So use `HmacDrbg::new(int2octets(x), bits2octets(h), &[])` and then
`generate`, whose trailing `update(&[])` is exactly the retry step. Expose it
as `rng::rfc6979::<D>(x_oct, h_oct) -> impl Iterator<candidate T>`, and have
the EC callers do only `bits2int` and the range test. The asym hunter wants one
ECDSA generic over the arithmetic trait (see the `CurveArith` entry in
`structural.md`).

## CON-026 - RSA public-key validity is decided twice, unevenly

Reported by the tls-crypto-asym hunter.

Sites:
- `rsa/boxed.rs:739-767` `check_modulus_size(policy)` +
  `validate_public_exponent(policy)`.
- `rsa/encoding.rs:100-135` `validate_public_exponent` +
  `validate_modulus_width` for `RsaPublicKey<L>`. It hard-wires
  `RsaPolicy::DEFAULT.max_exponent_bits` and `.min_bits`, takes no policy, and
  has no `max_bits`, which the fixed width supplies implicitly. Its doc says
  "Mirrors the boxed-key validator".
- `rsa/boxed.rs:877-882 keygen_exponent_ok` (test) restates the exponent rule
  a third time.

Owner proposed: one `RsaPublicParams::validate(n, e, policy)` in `rsa/`. The
fixed-width parser goes through the boxed parser and then narrows, as the
private key already does (`encoding.rs:249-251`). See the RSA-family entry in
`structural.md`.

## CON-027 - The ML-KEM encapsulation-key modulus check exists twice

Reported by the tls-crypto-asym hunter.

`MlKem768EncapsKey::from_bytes_validated` (`mlkem/mod.rs:287-299`) and the
embedded-key check in `MlKem768DecapsKey::from_bytes_validated` (`:191-200`)
each loop `for i in 0..3` over 384-byte chunks. The decaps version should call
the encaps check on the slice.

## CON-028 - "Is this verdict public?" has three exits from `Choice`

Reported by the tls-crypto-sym hunter, tagged a hazard.

The exits are `declassify()` (`ct/mod.rs:72`, documented as the one place),
`From<Choice> for bool` (`ct/mod.rs:99`, public and unmarked), and `unwrap_u8()`.
`ct/mod.rs:27-37` concedes that `declassify` and friends "compile to nothing ...
review aids". Production uses `bool::from` on secrets at `rsa/emsa.rs:154,627`,
`ec/ed25519.rs:413,427,453`, `ec/ecdsa.rs:310`, every Finished check in
`tls/conn/*`, `tls/crypto/aead.rs:470` and others. So the "public by
specification" marker covers only part of the crate, and nothing enforces it.

Owner proposed: `ct`. Make `declassify` the only exit in non-test code: drop
`From<Choice> for bool` or gate it to `cfg(test)`, and make `unwrap_u8`
`pub(crate)` for the limb-mask helpers only. A `brokkr.toml` text rule, like the
one already guarding `asm!` (`barrier.rs:11`), would hold the line.

## CON-029 - Constant-time masks from byte comparisons have three owners

Reported by the tls-crypto-sym hunter.

`ct::ord` and `ct::eq` exist, but `kdf/pbes2.rs:718-747` (`ct_le_u8`,
`ct_nonzero_u8`, `ct_in_range_1_to_16`) and `rsa/emsa.rs:90` (`ct_lt_u8`)
rebuild their own masks and call `ct::barrier::mask_from_bit` directly.
`ct/barrier.rs` claims to be the one barrier, and it is, but mask construction
has three owners.

Owner proposed: `ct` exports byte-mask helpers (`Choice::to_mask_u8`,
`u8::ct_le`), and PKCS#7 unpadding becomes one `ct::pkcs7_unpad`.

## CON-030 - The GCM counter after n blocks is computed four ways

Reported by the tls-crypto-sym hunter.

`gcm.rs:51 inc32`; `gcm.rs:378-379`, which recomputes `ctr0 + fused/16` mod
2^32 inline; the x86 kernels via `Lanes::add32`; and the aarch64 kernel in
`clmul.rs`. Owner proposed: a `GcmCounter(u128)` with `advance(n)`, so the tail
formula cannot be got wrong separately.

## CON-031 - Acceptable PBES2 salt and iteration counts differ by direction

Reported by the tls-crypto-sym hunter.

`encrypt` requires `salt_len >= 8` and `iterations != 0`
(`pbes2.rs:237-250`). `decrypt` accepts any non-empty salt and checks
iterations against `Pbes2Limits` (`pbes2.rs:112-138`, `parse_kdf_algid`). The
asymmetry is documented, but it is two policies for one question. Owner
proposed: `Pbes2Limits` carries `min_salt_len` and both directions apply it.

## CON-032 - What a stitched AEAD does on a failed open, twice, and not unwind-safe

Reported by the tls-crypto-sym hunter, tagged a hazard.

`gcm.rs:534-545` and `chacha20poly1305.rs:206-221` each re-encrypt the
decrypted prefix independently, each with its own doc caveat. GCM's doc admits
that unauthenticated plaintext exists in the buffer between the passes, and is
never restored if a panic unwinds in between (`gcm.rs:493-499`).

Owner proposed: a shared "decrypt-then-verify with restore" guard, a drop
guard that re-applies the keystream unless it is disarmed on success. That puts
the contract in one place and makes it unwind-safe.

## CON-033 - Which concrete digest a `HashAlg` means, and how Finished is verified

Reported by the tls-crypto-sym hunter.

`HashAlg` (`tls/crypto/schedule.rs:83`) is a run-time enum over generic
`Digest`s, and every site that needs an HMAC re-matches it:
`schedule.rs:186-187` (extract), `:432-435` (Finished),
`tls/conn/server.rs:3522-3525` (Finished and binder),
`tls/conn/client.rs:3732-3735`, and the SHA-256-only binder sites at
`server.rs:4986,5169` and `conn/mod.rs:10242,10311`.

Finished verification is then `bool::from(expected.ct_eq(body))` at six sites
(`server12.rs:1965,2020`, `client.rs:3369`, `client12.rs:2287`,
`server.rs:3093`), plus the binder compares at `server.rs:3766,3841`.

Owner proposed: in the hash layer, `enum DynHash { Sha256, Sha384, ... }` with
`hmac`, `hkdf_extract` and `hkdf_expand` methods. In the schedule, one
`verify_finished(key, transcript, presented) -> Result<(), BadFinished>`. See
the `HashId` entry in `types.md`.

## CON-034 - The HKDF empty-salt key is a second answer to an HMAC rule

Reported by the tls-crypto-sym hunter, as a surprise.

`hkdf_extract` special-cases an empty salt as `HashLen` zeros
(`hkdf.rs:27-31`). HMAC already zero-pads a short key, so the branch gives the
same result as `Hmac::mac(&[], ikm)`. It is harmless, but it is a second answer
to "what is the empty-salt key".

---

## HTTP

## CON-035 - "Is this response a hand-off (tunnel or upgrade)?"

Reported by the http-core hunter.

Sites:
- `straumr-http-core/src/server.rs:265 is_tunnel`.
- `straumr-http-core/src/response.rs:122`: `asked.connect && 2xx`.
- `straumr-http-core/src/client.rs:1107-1123`, which recomputes the same
  expression a second time, for state, after `interpret_response` already
  computed it for framing.
- `straumr-http-core/src/status.rs:222`, the CONNECT clause of
  `status_allows_body`.
- `straumr-proxy/src/handshake.rs:358-372`: `200..=299` means open.

They agree today. Owner proposed: `Status::hands_off(method)`, with
`ResponseInfo` storing the answer (as `Persistence::HandOff`, see BUG-014's
proposal) so the client state machine reads it and does not recompute it.

## CON-036 - "Is this start line, target or field line valid?": core and ws answer separately

Reported by both the http-core and ws hunters.

Sites:
- Core: `interpret_request` and `check_target` (`head.rs:925-1060`),
  `interpret_response` (`response.rs:102-120`), and `is_target_chars`, which
  also checks `%XX`.
- ws: `head::request_line` (`head.rs:119`) and `head::status_line`
  (`head.rs:133`), with `is_visible` as the target rule;
  `handshake::is_target` (`handshake.rs:144`: starts with `/`, visible, no
  `#`); and `WsUrl::read` (`url.rs:93-99`), which has its own `%XX` check.

They already disagree:
- ws accepts only exactly `HTTP/1.1`, and core reads `HTTP/1.2` to `1.9` as
  1.1.
- ws accepts any three-digit code (`head.rs:133` returns 0..=999, and the test
  at `ws/head.rs:327` asserts that `HTTP/1.1 999` parses), and core requires
  100..=599. The handshake turns out-of-range codes into `Refused { status }`,
  which is harmless only because 101 is the only accepted value.
- ws requires the space after the status code, and core tolerates `HTTP/1.1
  200` with no space.
- ws refuses targets starting with `//` and accepts any visible ASCII, while
  core applies RFC 3986 character rules and percent checks.
  `ServerHandshake::from_request("GET", "/a%zz", ..)` and
  `write_request(.., "/a%zz")` are accepted, while `WsUrl::parse` and the
  http-core server refuse them.

So a WebSocket request that a `straumr-server` front accepts can be refused by
`ServerHandshake::from_head`, or accepted with a different idea of the target.

A latent fail-open seam sits here too. `head::fields()` (`ws/head.rs:37`)
reparses each line with `parse_field_line` and silently drops lines that fail
(`filter_map`), relying on http-core's `UpgradeHeadScan` having validated them.
If the two validators ever diverge, a malformed second `Host` or
`Sec-WebSocket-Key` line would be dropped rather than counted, and the duplicate
checks in `from_request` would pass. The ws hunter wants it to be a hard error.

Owner proposed: core. `UpgradeHeadScan` returns typed `RequestLine` /
`StatusLine` and field spans (it already has `FieldSpan`). ws calls
`parse_request_head` / `parse_response_head`, which already take caller slots
and a `Limits`, and applies its stricter rules (GET, HTTP/1.1 only) on top of
the parsed values, without parsing a second time. A field that fails is an
error, never a skip. The http-core hunter also suggests a differential head
corpus in `straumr-family-tests`, run through every parser in the family. The
move of ws's grammar into core is in `structural.md`.

## CON-037 - "Does the request declare a body?": ws reads Content-Length itself

Reported by both the ws and http-core hunters.

ws `from_request` (`handshake.rs:351-356`) treats the lone byte string `"0"` as
the only Content-Length meaning no body. http-core's framing (`BodyFraming`,
`parse_decimal`) is what the server actually used to decide where the frames
start. So `Content-Length: 00` is length 0 to the server and `UnexpectedBody` to
ws. That fails closed, but it is the smuggling seam the code's comment worries
about, decided twice.

Owner proposed: behind an HTTP layer, `from_request(method, target, framing,
headers)` takes the layer's `BodyFraming` as input. Standalone, it calls the
http-core framing function. ws never interprets Content-Length itself; with a
parsed head the check is `head.framing() != BodyFraming::None`.

## CON-038 - "Which `#list` elements does this value hold?"

Reported by the http-core, ws and server hunters.

Sites:
- Core `list_elements` (`scan.rs:281`, `grammar.rs:185`), which is quote-aware,
  and `ListElements` / `RequestHead::header_list` (`head.rs:1768`).
- `straumr-ws/src/grammar.rs:19 list`, which splits on every comma. ws fails
  closed (a quoted member spoils the list), so there is no wrong accept, but
  the server's upgrade detection uses core's splitter, so the two can classify
  the same `Connection`/`Upgrade` value differently.
- `straumr-proxy/src/handshake.rs:704`, which splits on every comma, and the
  proxy `challenge`'s own quote tracker (`handshake.rs:670-697`).
- `straumr-server/src/web/compress.rs:266, 268, 275, 277` (`cache-control`,
  `vary`), the `content-type` media type (`compress.rs:259`), entity-tag lists
  (`files.rs:56-80`, with its own quote toggling), `Accept-Encoding`
  (`coding.rs`), `access-control-request-headers` (`headers.rs:107`, a plain
  `split(',')`), and cookies (BUG-024). `compress.rs` hand-rolls this because
  the outgoing `Response` has no `header_list`.
- `straumr-server/src/web/headers.rs:471 is_tchar` duplicates
  `grammar::is_token`, which the same file imports at line 8, and `trim_ows`
  duplicates `grammar::trim_ows`.

The comma splitters are harmless for token-only lists.

Owner proposed: core `list_elements` / `ListElements` on both incoming and
outgoing field stores (see the `FieldBlock` entry in `structural.md`). ws keeps
only its "member must be a token" check.

## CON-039 - Hop-by-hop membership is kept twice and held together by a test

Reported by the http-core hunter.

`forward.rs` has `is_hop_by_hop` (a linear scan of the `Connection` options)
and `HopByHop::contains` (a sorted binary search). Their agreement is pinned by
`test_hop_by_hop_set_agrees_with_is_hop_by_hop`. Owner proposed: keep
`HopByHop` only, with the public `is_hop_by_hop(name, options)` building the set
once or taking a `&HopByHop`.

The same pattern applies to `fast_field` and `parse_field` (`head.rs:1844`).
That duplication is deliberate for speed, and the hunter considers the agreement
test a reasonable price there. It is still two parsers of the field-line
grammar, so it should be fuzzed differentially, not only property-tested.

## CON-040 - Empty transfer-coding leniency is a positional magic number

Reported by the http-core hunter.

`interpret_request` calls `scan_fields(..., 0, false)` (no empty TE elements),
and `interpret_response` calls `scan_fields(..., 16, tunnel)` (up to 16). The
asymmetry may be deliberate, but nothing names it. Owner proposed: put it in
`ClientLeniency`, or in a `FieldScanPolicy` that requests and responses each
build explicitly.

## CON-041 - What status answers a refused request or a failed upload

Reported by both the http-core and server hunters.

The core half: `HttpError::status()` returns `Option<u16>`, and four callers
supply the fallback 400 themselves: `straumr-http-core/src/message.rs:217
Response::from_error`, `straumr-server/src/blocking.rs:779`,
`straumr-server/src/web/blocking.rs:744` and `straumr-server/src/web/drive.rs:338`.
ws has a second refusal writer (`ws/policy.rs:824`) with a different policy for
unknown codes. It writes "Client Error" or "Server Error" where core writes an
empty phrase (`status.rs:225`), so the two disagree on the reason phrase for an
unregistered code.

The server half: upload failure travels as raw HTTP codes in an
`Arc<AtomicU16>` (`web.rs:203` `Body::failure`; `web/drive.rs:221,294`;
`web/blocking.rs:705,714,730-734`). Writers store `413`, `408` or
`e.status().unwrap_or(400)`, and `0` means "no failure". Readers branch on the
integers: `Body::poll_read` checks `== 413` (`web.rs:211`), `Upload::read` maps
`408 => TimedOut, _ => InvalidData` (`web/blocking.rs:730`), and `App::call`
turns any non-zero value into `Response::new(status)` (`web.rs:697`). Then the
classification itself is written three times: `web/drive.rs:338` (parse error)
and `:396` (timeout); `web/blocking.rs:744` and `:806`; and `blocking.rs:470,
483` into `BodyError::Malformed` or `Timeout`. The two upload pumps,
`drive::Upload::run` and `web::blocking::Upload`, have parallel state machines:
both poll the engine, feed the `Meter`, send the interim 100 and classify
timeouts.

`App::call`'s reply override (`web.rs:697-705`) replaces a handler reply with
the latched failure status when `status < 400 || source.is_some() ||
error.is_some()`. A handler that already returned a buffered 4xx or 5xx keeps
it, but gets `close()`. The hunter calls this subtle and undocumented in types.

Owners proposed: `PeerError::status() -> Status` with no `Option` (see the
error-origin entry in `types.md`), plus a single `refusal_head(status)` writer
in core that ws uses. On the server: `enum UploadFailure { RouteLimit, Timeout,
Malformed(HttpError) }` in a `OnceLock` (or an `AtomicU8` behind a typed
accessor) that owns `status()` and `io_kind()`, and one sans-IO `UploadPump`
yielding `NeedRead(deadline) | NeedWrite(bytes) | Data | End |
Failed(UploadFailure)`. `BodyError` and `UploadFailure` become one type. The
override becomes `match (failure, reply.body)`.

## CON-042 - "May this request be pipelined?"

Reported by the http-core hunter.

Sites: `ClientConn::can_send` (`client.rs:804-820`) for the request in flight;
`send_pipelined` (`client.rs:699-709`) for the new request, with its own
conditions; and `next_queued` (`client.rs:729-733`), which hard-codes
`idempotent = true`, `upgrade_asked = false` and `connect: false` on the
assumption that the second check already ran. They agree today because CONNECT
is not idempotent and the two lists happen to cover the same cases.

Owner proposed: one `fn pipelinable(&RequestPlan) -> Result<(),
NotPipelinable>` on a per-request record (see the `RequestPlan` entry in
`structural.md`). The queue stores those records, so `next_queued` copies one
and no longer resets fields by hand.

## CON-043 - "Was the request sent?" (retry safety)

Reported by the http-client hunter.

Sites:
- `Error::before_dispatch` (`request.rs:173-206`): a 30-arm table.
- `session.rs:390-398`: maps `SendError::{Busy, GoingAway, Closed}` to
  `NotSent` and everything else to `Invalid`.
- `session.rs:692-699`: `Refused` only if `remote && !answered && interim == 0
  && REFUSED_STREAM`.
- h2 `conn/mod.rs:1523-1536`: turns streams above GOAWAY's last-stream-id into
  a synthesised `Reset { REFUSED_STREAM, remote: true }`, which the session
  then re-classifies by the rule above.
- `Session::admit` (`session.rs:459-469`): `NotSent` versus `TotalTimeout`.
- `Client::send` (`client.rs:417-422`): re-labels `before_dispatch` errors
  after a redirect.

Owner proposed: the engine knows whether bytes of this stream left the socket.
Mint a `Dispatch::{NotSent, MaybeSent, Sent}` fact where the error is created
and carry it in `Error`, rather than reconstructing it from the kind.

## CON-044 - "Is this connection still reusable, or retired?"

Reported by the http-client hunter.

`cap.retired.store(true)` is written at nine sites in `session.rs` (among them
lines 473, 525, 531, 591, 618, 641 and 1078). Reuse is also gated by
`Entry.reusable = forward.is_none()` (line 919), by `tick` ending a forward
session when `used == 0` (line 772), by `max_idle_per_host == 0` in
`Session::end` (line 530) and in the client's `acquire` (line 293), and by the
folded `pool_idle` (`client.rs:210`). "Forward-proxy connections are single
use" is stated three times: `reusable`, `tick`, and the `retired` write on the
first response.

Owner proposed: one `ConnState { Open, Draining(reason), Closed }` on
`Capacity`, with transitions in one function and the reason kept. That would
also feed diagnostics, which today report only `HttpConnectionRetired`.

## CON-045 - The interim-response cap has two types and two owners

Reported by the http-client hunter.

HTTP/1: `ClientLimits.h1_interim: u16`, enforced inside the h1 engine
(`with_max_interim`), failing with an `HttpError` that surfaces as `Protocol`.
HTTP/2: `ClientLimits.h2_interim: u8`, enforced in `session.rs:668-671` by
counting `Event::Informational`, failing with `Error::Limit`. Owner proposed:
one `interim` limit passed to both engines, with one error kind.

## CON-046 - "Is this a resumable download?"

Reported by the http-client hunter.

`resume::check` (`resume.rs:82`) decides it by `pin.is_some() ||
sent.contains_key(IF_RANGE)`, so a user who sets `If-Range` by hand gets the
strict resume semantics. It then re-derives the offset by parsing the `Range`
header text it sent (lines 86-89), even when `pin` already holds the offset.
The `Range` text is built in `request.rs:354-360` and parsed back in
`resume.rs:68,86`.

Owner proposed: `Download` alone decides, so a resume is a resume because the
request was built as one, and the offset is never round-tripped through header
text.

## CON-047 - Deadline racing is implemented twice in the HTTP client

Reported by the http-client hunter.

`client::until` (`client.rs:180`) and `route::until` (`route.rs:129`) are two
implementations, and only the route one checks "already expired" first.
`follow` checks `now >= end` itself (line 510), `acquire` checks it after
dialing (line 376), and `Session::admit` checks it a third time. The re-checks
are fine. Owner proposed: one `Deadline::race(fut, on_expiry)` on
`clock::Deadline`.

## CON-048 - Which ALPN the server may pick, and what it means

Reported by the http-client hunter.

`tls.rs:136-141` rejects a protocol outside the offer. `transport.rs:243-246`
maps it to `Protocol` and rejects unknown values again, spelling `b"h2"` twice
(`transport.rs:238-246`). straumr-tls exports only `ALPN_HTTP_11`.

Owner proposed: `Protocol::alpn()` and `Protocol::from_alpn()`, plus a
TLS-layer guarantee that the result is in the offer (which straumr-tls should
enforce itself, if it does not already).

## CON-049 - The cross-origin User-Agent rule is written twice

Reported by the http-client hunter, as a smell.

`follow` adds `User-Agent` after leaving the origin only if the value is not
sensitive (`client.rs:469-473`), and the cross-origin scrub separately keeps
`USER_AGENT` only if it is not sensitive. Same rule, two sites. The redirect
policy extraction in `structural.md` would own it.

## CON-050 - How a head error and a head timeout are presented

Reported by the server hunter.

Sites:
- `blocking.rs:769 HeadErrors::response`: `Detailed` or `Empty`, chosen by
  config. A timeout gives 408 or silence.
- `web/drive.rs:714-733`: on a timeout during `Progress::Head`, the web driver
  always sends `408 + close`, run through `app.decorate` (CORS headers).
- `web/drive.rs:736`: a parse error always uses `HeadErrors::Detailed`, so the
  web layer has no `Empty` mode.
- `stub.rs:560-566`: `Response::from_error`, which is `Detailed`, ignoring the
  `head_errors` setting the stub's `Config` carries.
- The "feed EOF and poll once before answering a partial head" sequence
  appears at both `blocking.rs:589-592` and `web/drive.rs:715-716`.

Owner proposed: one `HeadFailure` policy object, preferably in http-core next to
`Response::from_error`, that both drivers call. `head_errors` becomes a field of
the shared connection config (CON-053).

## CON-051 - Unknown `Expect` → 417, three times, configurable once

Reported by the server hunter.

Sites: `blocking.rs:692` (417 unless `route_unknown_expectations`);
`web.rs:723 App::dispatch` (always 417, no opt-out); `stub.rs:471` (always 417,
sent with `conn.respond` and without the Date header the other replies get).

Owner proposed: the engine. `ServerConn` emits the 417 as a policy outcome
(`ServerEvent::Refuse(status)`), or exposes `head.expectation() -> Expectation
{ None, Continue, Unknown }` and a single `refusal()` helper.

## CON-052 - "Is this request's body too large to collect?"

Reported by the server hunter.

Sites:
- `blocking.rs:613` (`Length(n) if n > collection_limit` → `TooLarge`) and
  the streaming check at `:474`.
- `stub.rs:483,496`: the same two checks, copied, giving `BodyTooLarge`.
- `web.rs:731` (`content_length > limit || known > limit` → 413) and the
  streaming check in `Body::poll_read` (`web.rs:225`).

`blocking.rs:474`'s `self.config.collection_limit - body.len()` is safe only
because the check before each extend keeps `body.len() <= limit`, and the stub
copies the same subtraction (`stub.rs:496`).

Owner proposed: a `BodyBudget` type with `admit(framing) -> Result<(),
TooLarge>` and `take(n)` (see the `BodyLimit` entry in `types.md`), which also
removes the reliance on ordering.

## CON-053 - Connection-level config and defaults, chosen per driver

Reported by the server hunter.

Two `Config` structs repeat `clock`, `wall_time`, `limits`, `head_timeouts`,
`connection_timeout`, `write_timeout`, `linger_timeout` and `linger_bytes`
(`blocking.rs:147`, `web/drive.rs:13`), with different defaults:
- head budget 10 s versus 30 s, and idle `None` versus 60 s;
- body limit `Limits::new()` versus `u64::MAX`;
- keep-alive `ConnectionPolicy::Close` versus `keep_alive: true`;
- read slice `head_read_slice` 100 ms (`NonZeroU64`) versus `read_slice` 100 ms
  (`Duration`);
- `Admission::max_pending` 0 in `blocking::Config` (`blocking.rs:201`) versus
  16 in `web::blocking::Server` and `runtime::Server`;
- `TcpOptions`: none for both blocking servers, keepalive plus a 90 s user
  timeout for `runtime::Server` (`runtime.rs:297`).

`adapter::transport()` (`adapter.rs:19`) copies six fields from the web config
into a blocking config and takes `..Config::default()` for the rest. So the web
layer's transport silently runs with the blocking defaults for
`head_read_slice` and `admission`. `Link::plain` patches in `drain_timeout`
and `Link::secure` patches in `handshake_timeout` (`adapter.rs:127-144`).

Owner proposed: one `TransportConfig` (clocks, write and linger budgets,
connection deadline, read slice, TCP options) and one `ExchangeConfig` (limits,
head timeouts, head-error policy, expectations, keep-alive), shared by both
layers. Each server holds one of each, with no conversion function. See the
transport/exchange split in `structural.md`.

## CON-054 - When and how a server connection says goodbye

Reported by the server hunter.

Sites:
- `blocking.rs:535 Driver::close`: the half-close budget is `min(remaining,
  write, linger, MAX_OS)`. It discards when `unread || discarded`, and a linger
  error is reported as `Failure(Linger)`.
- `runtime.rs:134` tokio `Socket::close`: the budget is `write`, or
  `min(write, linger)`. It discards only when `unread` (there is no
  `discarded` probe state), and a linger error goes through `ServerFailed`.
- `blocking/secure.rs:81-90`: after `drive` returns `Ok`, close_notify is
  sent separately with `min(remaining, write)`.
- `web/drive.rs:664,672,731,757`: the web driver calls `w.close(false)` on
  stop and on idle expiry so that TLS gets close_notify (comment at `:664`).
  The plain blocking driver returns without closing, and `secure.rs` covers
  that case.

The zero-linger budget already differs: the blocking driver clamps to 1 ns,
and tokio uses the full write timeout.

Owner proposed: a `Closing` policy computed once (`budget(remaining, cfg)`,
`should_discard(unread, discarded)`) over a transport trait that has
`finish_writing` and `discard(limit, deadline)`. Both the blocking and the
tokio wire call it.

## CON-055 - Admission: queue or reject, when a waiter expires, and whom to evict

Reported by the server hunter.

- `listener.rs:714-721` and `runtime.rs:505-511` contain the same predicate,
  `max_connections != 0 && pending.len() < max_pending &&
  !admission_timeout.is_zero()`.
- The expiry check `now - start >= admission_timeout` appears at
  `listener.rs:669` and twice in `runtime.rs` (`:460`, `:487`).
- Idle eviction under pressure differs. `listener.rs:197 evict(wanted)` evicts
  the oldest idle connections, one per waiter. Tokio's `Pressure`
  (`runtime.rs:56`) wakes one arbitrary idle reader per `notify_one`, and only
  while `full`.

Owner proposed: a sans-IO `AdmissionQueue` (`push`, `next_deadline`,
`expire(now)`, `admit(slots_free)`, `evict_wanted`) used by both accept loops,
which then differ only in how they wait. See the admission-loop entry in
`structural.md`.

## CON-056 - What counts as the peer having gone, per transport

Reported by the server hunter.

`blocking/context.rs:134` (plain): `PROBE_READS` nonblocking reads, where 0
means gone and data is discarded. `tls/stream.rs:169` (TLS): the same loop
through the TLS record layer, with `UnexpectedEof` also meaning gone. They share
constants but decide separately.

Owner proposed: one `probe(read_now: impl FnMut(&mut [u8]) ->
io::Result<Option<usize>>)` that takes the transport's try-read.
`Endpoint::try_read` and `tls::Stream::try_read` already have that shape.

## CON-057 - How long an idle worker thread lives

Reported by the server hunter.

`web::blocking::Server::worker_idle_timeout` (configurable, used by the
`Poller` spare threads) and `sync.rs:66 LINGER = 10 s` (a fixed,
process-global pool) are two thread pools that each decide this.
`Workers::default()` also fixes the sync call limit at 256 (`sync.rs:27`), with
no tie to `Admission::max_connections`. Owner proposed: one pool, owned by the
server, with one setting (see the thread-pool entry in `structural.md`).

## CON-058 - The "invalid response → 500" fallback, three times

Reported by the server hunter.

`blocking.rs:508-523`, `web/drive.rs:552-582` (three sub-cases) and
`stub.rs:180-191` each run `respond_head_dated` and, on error, clear the output
and retry with `crate::invalid_response()`. Their diagnostics have drifted: the
blocking driver reports `Failure(Response)`, the web driver
`ServerFailed{Response, kind}`, and the stub `ServerStubFailed{Other}`.

Owner proposed: a `ServerConn::respond_head_or_fallback` in the engine, or a
crate-level `head_out(conn, response, date) -> (Plan, Response)`.

## CON-059 - "Bytes left in the declared body" is checked four times

Reported by the server hunter.

`web/drive.rs:600`'s `Sink` and `Nothing` re-derive "the producer wrote a
different length than declared" separately from the engine's `length_reached`
and `BodyLengthMismatch`. `Encoded::push` (`compress.rs:104`) and
`expect_eof` are the other checks. Owner proposed: the engine owns "bytes left
in the declared body" and exposes it.

---

## WebSocket

## CON-060 - When a WebSocket connection ends, and who closes the transport (four owners)

Reported by the ws hunter.

Sites:
- Engine: the closed branch of `Connection::on_time` (`conn.rs:1924-1940`), its
  `sent_close` branch (`1947-1956`), and `next_deadline` (`2025-2053`), which
  recomputes the same rules independently. `should_close_transport` (`2103`)
  answers "the server closes first".
- Blocking driver: `Ending` plus `watch()` (`blocking.rs:514`), `late`,
  `exhausted`, `searched`, `timed_out()`, with deadline starts in `flush()`
  (`966`) and on read errors (`718`). It uses seven bools (`write_failed`,
  `unreported`, `held`, `unflushed`, `overdue`, `unticked`, `dead`).
- Tokio driver: its own `Phase { Open, Closing, Ending, Ended }`
  (`tokio.rs:322`), with deadline starts in `end`, `over`, `closing` and
  `poll_write`, a role check in `poll_end` (`774`, "server shuts down") and
  linger logic (`879`).
- Both drivers call `take_close_timeout()`, which turns the engine's close
  timer off. So the engine's close-timeout code in `on_time` and
  `next_deadline` is live only for sans-IO users: two implementations of
  "close timeout", each exercised in a different mode.

Disagreement today: the tokio server shuts the stream down in `poll_end` once
output drains, which `should_close_transport` agrees with for servers. For
clients, tokio ends the outcome before EOF and lingers later, while
`should_close_transport` requires `eof || failed`. The tokio core never calls
`should_close_transport`, so these can drift with nothing to catch it. The
comments in both drivers spell out the same rules word for word ("A failure was
told already...", "Past the deadline the search has its own bound...").

Owner proposed: a sans-IO `Ending`/`Closer` state machine inside the core (an
extension of the lifecycle `Phase` in `types.md`). It owns the deadline, the
post-deadline search allowance, the "who shuts down" rule and the "what to
report last" rule. It takes `now` and read/write outcomes and emits `Action {
Write, Read(max), Shutdown, Deliver(outcome), Done }`. Both drivers become I/O
pumps for it, and the engine's own close timer merges into the same machine
instead of being switched off. See the driver-core entry in `structural.md`.

## CON-061 - The encoded size and fragmentation of a frame or message

Reported by the ws hunter.

Sites: `FrameHeader::encoded_len` and `encode_to_slice` (`frame.rs:320, 381`);
`Writer::frame_size` and `message_size` (`conn.rs:476-500`); `Writer::raw_frame`
(`678-717`), which writes the header itself as "the hot path" and repeats the
length-encoding thresholds of `encode_to_slice`; and the tokio `Item::size`
(`tokio.rs:933`), an upper bound built on `MAX_HEADER_LEN` per frame.
Fragmentation by `send_frame` is decided in `Writer::write_fragments` (`531`)
and again in `PreparedMessage::encode` (`prepared.rs:107`). They agree today.

Owner proposed: `frame.rs` holds a `const fn header_len(len, masked)`, one
`encode_header_into(&mut [u8;14], ..)` that `raw_frame` calls, and a `Fragments`
iterator used by the writer, `PreparedMessage` and `Item::size`.

## CON-062 - The default port of a scheme

Reported by both the ws and proxy hunters.

Sites: `straumr-ws/src/url.rs:102` (ws 80, wss 443),
`policy::web_scheme_port` (http/https), `AcceptPolicy::host_allowed`
(`policy.rs:479`, `secure → 443/80`), `dial::http_url` (which relies on WHATWG
`port_or_known_default`), and `straumr-proxy`'s `Target::slot()` and
`pac_url()`, which pick the default port through `slot()`.

Owner proposed: a `Scheme` enum in http-core (`Http, Https, Ws, Wss`) with
`default_port()` and `is_secure()`. The ws transport flag and the proxy's
target scheme map onto it (see the scheme entries in `types.md`).

## CON-063 - What a non-101 response means on the WebSocket client

Reported by the ws hunter.

`HeadReader::client` → `verify` → `HandshakeError::NotSwitching(status)`
throws away the headers (Location, WWW-Authenticate, Retry-After).
`HeadReader::upgrade` (`pub(crate)`, `handshake.rs:1432`) returns
`Error::Refused(Refusal)` with the headers kept. So the public sans-IO API gets
the poorer answer and the drivers get the richer one.

Owner proposed: one client opening machine (see `structural.md`) that returns
`Opened | Refused(Refusal) | Rejected(ResponseRejected)`. `NotSwitching` goes.

## CON-064 - Subprotocol selection, twice

Reported by the ws hunter.

`ServerHandshake::select_protocol` (`handshake.rs:563`) and
`AcceptPolicy::check` (`policy.rs:578`) each loop over "server preference
first". They agree today. Owner proposed: `check` calls `select_protocol`, or
`select_protocol` is removed.

## CON-065 - The Origin's scheme under `with_secure` is read two ways

Reported by the ws hunter.

`check` (`policy.rs:567-577`) compares the raw Origin string with `"https://"`
by prefix, while `permits` has already parsed the same Origin into `Origin {
scheme }`. The rule is applied only to `SameOrigin`, not to `AllowList`, which
pins the scheme through its entries. Owner proposed: `OriginPolicy::permits(
origin, host, transport)`, using the parsed scheme.

## CON-066 - Two URL parsers kept in step by a run-time agreement check

Reported by the ws hunter.

`WsUrl::read` (its own parser) and `straumr_http::Url::parse` (WHATWG).
`dial::http_url` (`dial.rs:341`) runs both and refuses the request when host or
port differ (`ParserDisagreement`), and a unit test covers a few vectors.

Owner proposed: one parser. Either `straumr_http::Url` learns `ws`/`wss` and
`WsUrl` becomes a thin view (scheme, authority, origin-form target with the raw
bytes kept), or `WsUrl` produces the connector `Target` directly without a
second parse.

## CON-067 - WebSocket message-progress timers, twice

Reported by the ws hunter.

`progress_overdue` (`conn.rs:2570`) mutates the clocks and decides "due".
`next_deadline` (`2055-2072`) re-derives the same "since" logic without
mutating (`started == UNSET || !same → now`). They agree only because the two
closures are kept in step.

Owner proposed: one `ProgressTimer { started: Option<Millis>, seq }` with
`observe(active, seq, now)` and `due(limit) -> Option<Millis>`, used by both.

## CON-068 - The WebSocket opening I/O loop, three to five times

Reported by the ws hunter.

Server: `blocking::accept_handshake` (`blocking.rs:224`) and
`tokio::accept_with` (`tokio.rs:1036`), each with the same "best-effort refusal
write plus report" policy. Client: `blocking::connect_handshake` (`392`),
`tokio::connect_with` (`1097`) and `dial::upgrade` (`dial.rs:357`). There are
three `read_some` variants (blocking, tokio, and dial's inline one). The shared
decisions are the chunk size, EOF meaning `UnexpectedEof`, what to do on
refusal, and how leftover bytes are handed over. `dial::upgrade` also squeezes
`Error::Protocol/Closed` into `DialError::Io(io::Error::other(..))`, turning a
typed outcome into prose.

Owner proposed: the sans-IO client opening in `structural.md`, symmetric with
the server's `Acceptor`, so each driver is about 20 lines of I/O around it.

---

## Proxy

## CON-069 - "Does this request go forward (absolute-form) or through a tunnel?"

Reported by the proxy hunter.

Sites:
- `straumr-proxy/src/http.rs:48`: `forward && !request.tunnel && scheme ==
  "http" && address.is_none() && protocol == Http1`.
- `straumr-proxy/src/connector.rs:345`: `plan.forward && proxy.scheme ∈ {Http,
  Https} && !provider.wants(proxy) && headers ⊆ {Proxy-Authorization}`, then
  `headers.len() > 1` is an error. This sits inside a 50-line closure that also
  does login admission.
- `straumr-http/src/session.rs:471` and `:878`: refuse a forward transport for
  a non-http URL or for h2.
- `straumr-ws/src/dial.rs:288`: refuses a forward transport.

The hunter considers the last two deliberate re-checks at chokepoints. The
first two are one decision split across two files by accident of which data is
in scope: the HTTP layer decides the request half, and the connector decides
the proxy half.

Owner proposed: `fn forward_plan(&Proxy, &RequestShape, Option<&dyn
LoginProvider>) -> Option<ForwardPlan>` in a new `forward.rs`, which also takes
the `Forward` struct and the forward branch of `open()`.

## CON-070 - Two clocks inside the proxy crate

Reported by the proxy hunter.

`tuning::Budget` always uses `SystemClock` (`monotonic_now`). `Resolver`,
`ProxyConnector`, `PacScript::runtime.clock` and the PAC `Cache` use the
injected `straumr_http::Clock`. So inside one `PacScript`, quarantine expiry
uses the injected clock while call deadlines use the system clock, and
`Resolver::lookup` budgets with the system clock while caching settings by the
injected one. With a test clock or a paused clock the two disagree.

Owner proposed: `Budget::new(&dyn Clock, Duration)`, with `Budget` holding the
clock.

---

## SFTP

## CON-071 - Which SFTP errors invalidate a checkpoint

Reported by the sftp hunter.

`download` resets on `Changed` (`client.rs:909`). `upload` resets on `Changed |
SizeMismatch` (`client.rs:1055`). The doc of `Error::Changed` says "the
checkpoint has been reset", and the doc of `SizeMismatch` says nothing about the
checkpoint. The difference may be intended, since a download has no
`SizeMismatch`, but nothing records that. The rule "a checkpoint belongs to one
path" is also written twice, copied exactly (`client.rs:902-906` and
`1044-1048`).

Owner proposed: a `Checkpoint` trait or a shared `CheckpointState { path,
offset }` with `bind(path) -> Result<()>` and `invalidate_on(&Error)`. Better,
`Error::invalidates_checkpoint()`, so callers and the client read one answer.

## CON-072 - Which extension an SFTP request needs

Reported by the sftp hunter.

Sites, all in `client.rs`: `need(Extension::POSIX_RENAME)` in `posix_rename`
and in `upload_atomic` when not exclusive; `need(HARDLINK)`; `need(STATVFS)`;
`need(FSYNC)` in `sync_file`, in `upload` when `options.fsync`, and in
`upload_atomic` when `options.fsync`; and `supports(LIMITS)` in the handshake.
The encoder separately decides which extension name to write for each `Request`
variant (`wire.rs:476-501`). `send_file` sends `Request::Fsync` and relies on its
callers having called `need` first, so a new caller of `send_file` could skip
it.

`wire::extension` (byte constants) and `wire::Extension` (name and version)
also name the same five things twice. `extension::*` exists only so the encoder
and public users get `&[u8]`.

Owner proposed: `Request::extension(&self) -> Option<Extension>` next to the
encoder, with `Session::request` refusing an unsupported request as
`Error::Unsupported(Capability::Extension(..))`. The early checks in `upload`
and `upload_atomic` stay as re-checks that read from the same function. Make
`Extension` public and drop the byte-constant module.

## CON-073 - Which SFTP reply fits which request, checked twice and decoded twice

Reported by the sftp hunter.

`Session::queue` maps a `Request` to an `Expect` (`session.rs:165-174`), and
`accept` checks the fit, including a full trial decode of `StatVfs` and
`Limits` payloads (`session.rs:253-254`). Each client method then matches the
reply shape again (`Reply::Attrs(a) => ..., other => refused(...)`) and decodes
the payload a second time (`client.rs:149, 595`). `refused()` keeps a
`Protocol("an unfit reply")` branch for shapes the session already ruled out
(`client.rs:1337`).

Owner proposed: typed calls, `session.request::<Stat>(path) ->
Ticket<Attrs>`, where `Ticket<R>::take()` returns `Result<R, Status>`. The
session decodes once into the typed answer (`StatVfs`, `Limits`,
`OneName(Vec<u8>)`, `Data(Vec<u8>)`). `refused`'s unreachable branch, the
`Name(mut names) if !names.is_empty()` guard (`client.rs:453`) and the second
decodes all go away. The hunter likens this to the typestate move in `ed029df`.

## CON-074 - When an SFTP phase must end, with two overflow policies

Reported by the sftp hunter.

"The lesser of the hard deadline and a phase timeout" is written three times:
`step` (`client.rs:186-187`), `last_words` (`231-232`) and `close`
(`1291-1292`). There are also two "start + duration" functions with different
overflow policies: `client::after` falls back to `start`, which makes it due at
once, and `limits::deadline` returns an `InvalidConfig` error.

Owner proposed: one `Client::bounded(timeout) -> Instant`, and one overflow
policy.

## CON-075 - "Is this path an existing directory?" twice inside `create_dir_all`

Reported by the sftp hunter.

The same three-way rule (`is_dir()`, or permissions unknown followed by an
opendir probe) appears twice in one function (`client.rs:520-539` and
`545-551`). Owner proposed: `async fn is_directory(path) ->
Result<Option<bool>>`.
