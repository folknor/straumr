# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong. Type-axis findings
are in `types.md`, scattered decisions in `consolidations.md`, and defects in
`bugs.md`. Many of the moves below are the home those entries ask for, and they
say so.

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

## TLS engine and session

## STR-001 - Give TLS 1.3 the drive loop TLS 1.2 already has

Reported by the tls-handshake hunter, as its headline.

The TLS 1.2 side has been pulled into one shape (`Records12` + `Engine12` +
`drive`). The TLS 1.3 client and server each carry their own copy of the
processing loop, the close and failure policy, and the KeyUpdate machinery:
- `client.rs:1982 process_new_packets` and `server.rs:1548`;
- `client.rs:2166/2206 handle_key_update`/`send_key_update` and
  `server.rs:1721/1755`, identical apart from which secret is read and which is
  written;
- `maybe_auto_key_update` at `client.rs:1916` and `server.rs:1464`;
- `request_key_update` in both files.

They already drift slightly. On the `Ok(None)` KeyUpdate-reply failure, the
server sets `self.state = State::Closed` directly (`server.rs:1643`), while
every other path goes through `close()`, which also drops `pending_flight`. That
is harmless while Connected implies no pending flight, but it is the kind of
drift the 1.2 `drive` removed.

Move: a `drive13<E: Engine13>` in `common.rs`, whose trait has
`handle_handshake`, `on_app_data(len)`, `handshake_completed` and `close`. A
`TrafficSecrets { read, write, suite, consecutive_updates, sent, received }`
owns the KeyUpdate step, the flood guard and auto-rekey for both roles.
`client.rs` and `server.rs` are left with only handshake message handlers. The
hunter expects each file to lose several hundred lines, and this class of bug to
disappear. It is the `ed029df` move applied to 1.3.

## STR-002 - One resumption module per role, not per version

Reported by the tls-handshake hunter.

Ticket key binding, the ticket clock, resumed-client-leaf acceptance (server)
and session scoping (client) are version-independent policy spread over four
engine files (CON-001 to CON-004). The 1.3 ticket format is embedded in
`server.rs:3892-4236` (`TICKET13_*`), while 1.2 has its own `ticket12.rs`, which
the hunter calls an accident.

Move: `conn/resume/{server,client}.rs`, with both ticket formats moved next to
it, as the single owner.

## STR-003 - Per-version engine configs: a second config layer, translated four times

Reported by both the tls-handshake and tls-session hunters.

`ClientConfig` (about 240 lines, with a public builder), `ServerConfig`,
`ClientCertConfig`, `ReplayWindow`, `StoredSession` and `StoredSession12` all
live in the handshake files, and their builders (cert-type preference, ALPN,
record size limit, CRLs, verification time, ticket key) are re-spelled for 1.2
and 1.3. The session scope owns `tls::Config`, so these look like a second
config layer.

`connection.rs` then translates `Config` into four engine configs
(`tls13_client_config`, `tls12_client_config`, `tls13_server_config`,
`tls12_server_config`, about 650 lines). About 60% of each body is identical
(ALPN, CRLs, verification time, signature policy, cert-type preferences, RPK
lists, key log, clock, verifier). The `opts.rs` destructure-everything guard is
a good drift alarm, but it guards four hand-maintained copies.
`SigningKey::to_server_key_13` and `try_into_server_config_12` live in
`config.rs` but construct `conn::` types, which is translation too.

Move: one config, with per-version projections built in the session scope and
holding the typed values from `types.md`. A shared `EngineCommon` struct, built
once per `Config` and holding exactly the common fields, that every engine
config embeds. Each translator then writes only its version-specific fields,
and the `let _ = (...)` inert lists shrink to the genuinely version-specific
options. The session hunter calls this the `be5b631` move for config.

## STR-004 - Replace the hand-rolled six-way engine dispatch with a trait

Reported by the tls-session hunter, who calls it a big rewrite worth doing.

`Engine` has six variants, and `ServerConnectionAuto` and `ClientConnectionAuto`
each add a second two-way dispatch. Of `connection.rs`'s first 2,000 lines,
roughly 1,200 are `match` arms forwarding the same call. Every new accessor
costs about ten arms, and every version-specific rule is restated in each
wrapper: early data, external signing (CON-009), `negotiated_version`, and the
exporter rule "an empty context means no context on 1.2", which is decided at
`Connection::tls_exporter`, `ServerConnectionAuto::tls_exporter` and
`ClientConnectionAuto::tls_exporter`.

Move: a crate-internal `trait SessionEngine` (read, process, write, send, recv,
close, abort, status, `negotiated()`, `pending_signature`, ...) implemented by
the four engines in `conn/`. Then:
- `Connection { engine: EngineSlot, lifecycle, signer: SignBroker, capture }`
  with `EngineSlot = Pending(VersionSelector) | Live(Box<dyn SessionEngine>)`;
- the client and server auto front ends become one `VersionSelector` (buffer,
  decide, build, replay), where only "decide" differs by role;
- negotiated parameters become one `Negotiated { version, suite, group, alpn,
  scheme, ... }` struct that the engine fills in once, rather than 15
  accessors with six arms each.

The hunter likens it to `ed029df`, applied one level up.

## STR-005 - Split `connection.rs` by job, and point its edges the right way

Reported by the tls-session hunter.

`connection.rs` (5.5k lines, about half tests) holds: (a) the public
`Connection` facade; (b) the four config translators (STR-003); (c) the
resumption-evidence policy (`ResumptionSession`, `Evidence`, `Capture`,
`prepare_client`); (d) the `Platform` verifier adaptor; (e) the suite name
table and restriction predicates; and (f) about 2,800 lines of tests.

Edges that point the wrong way:
- `config.rs` calls `connection::restriction_allows_tls12/13`, so config
  depends on the connection file (fixed by CON-008).
- `opts.rs` imports `connection::ResumptionSession`, so the option groups
  depend on the connection facade.
- `ResumptionSession::valid` re-implements the verification sequence
  (CON-013).

Move: `connection/{mod.rs, select.rs (version selector), translate.rs,
resumption.rs}`. The `Platform` adaptor moves to `pki/`: it classifies
certificate failures and calls `pki::platform_leaf` and `is_self_signed`, which
is trust policy, not session plumbing. The suite helpers go to the registry.

## STR-006 - `common.rs` mixes the record core with peer-authentication policy

Reported by the tls-handshake hunter.

`parse_certificate_request_13`, `check_raw_public_key` and
`run_certificate_verifier` are peer-authentication policy and belong with the
pki glue. The record-layer half (`RecordBuffers`, `HandshakeReassembly`,
`ReceiveBudget`) is the true shared core for both versions.

Move: a `conn/records.rs`, with `record12.rs` and a `record13.rs` (the current
record parts of `ConnectionCore`) as siblings.

## STR-007 - `ConnectionCore` exposes setter pairs instead of transitions

Reported by the tls-handshake hunter.

`set_app_data_allowed`, `close_ccs_window`, `set_ccs_window_open`,
`set_early_data_routing`, `set_inbound_record_size_limit` and
`begin_skip_early_data` are each called from the engines in the right order.
`is_quiescent` checks eleven fields.

Move: one `enum Epoch { Initial, EarlyData, Handshake, Application }`,
transitioned by `install_read(epoch, crypter)`, from which the CCS window,
app-data permission, early routing and when the inbound limit is armed all
derive. `is_quiescent` shrinks to about three checks. The hunter calls this the
typestate move `ed029df` made for 1.2.

## STR-008 - `conn/stream.rs` is neither a real driver nor a test harness

Reported by the tls-handshake hunter.

It is `#[cfg(test)]` only, yet it declares `pub trait ConnectionIo` and `pub
struct Stream`, with test-only impls scattered at the bottom of each engine file
(`client12.rs:2432`, `server12.rs:2215`, ...). Either it is the real blocking
driver and should be compiled, or it is a test harness and belongs in the test
tree.

## STR-009 - TLS dead and stale surface: ECH branches and an unused ticket nonce

Reported by the tls-handshake hunter.

- `client.rs:3643 config_wants_real_ech` always returns `false` (wrapped in a
  redundant block). Every ECH branch it guards (`client.rs:1307`, and the TLS
  1.2-offer logic after it) is dead code. Either ECH is wired or the branches
  go, because they read as though they were live.
- `ReceivedSessionTicket::nonce` is `pub` with `expect(dead_code, ...)` outside
  tests.

## STR-010 - TLS test layout follows file growth and audit history

Reported by both the tls-handshake and tls-session hunters.

`conn/mod.rs` is about 10k lines of tests in five modules (`loopback_tests`
~4400, `tls12_loopback_tests` ~3260, `audit_regression_tests` ~2270, `keylog`,
`conformance`) plus three small free functions. Splitting by origin ("audit
regression") is an accident of history, not of design. `connection.rs` carries
about 2,800 lines of cross-engine interop tests (auto client against a 1.2
server, RPK, PSK, signer device, close_notify), with `tests_options.rs` and
`tests_handover.rs` beside it as siblings. `drive_pair`, `try_drive_pair`,
`drive_until_error` and `drive_and_exchange` are each defined locally in more
than one place.

Move: organise by protocol property (record layer, early data, resumption,
KeyUpdate, mTLS, alerts, versions, signing, options, handover) in
`conn/tests/*.rs` and `tls/tests/*.rs`, over one shared `pair` harness. A file
per property is also where the pairwise 1.2-versus-1.3 agreement tests would go
until the duplicates in `consolidations.md` are merged.

## STR-011 - TLS drivers: one wire queue, and signer readiness visible before the handshake

Reported by the tls-session hunter.

- `stream.rs` and `stream/asynchronous.rs` share `TlsStream`, with the
  async-only `written` cursor behind `cfg`. The sync path writes with
  `write_all` and keeps no cursor, so `into_parts`' "queued" check means
  something only under the async features (it is `false` otherwise). A single
  `WireQueue { buf, written }` for both drivers makes it one rule.
- Signer readiness is decided per driver: sync waits on `Readiness`, async
  refuses it with `Unsupported` (`asynchronous.rs:223, :256`). It is not
  surfaced in the type system or on `Config` (`has_handshake_signer` says
  nothing about readiness), so a caller learns it only at handshake time.
- The async driver runs its own process-global timer thread (`TIMERS`) and one
  OS thread per blocking-verifier handshake (`Worker::new` per handshake). That
  is not a defect, but it is policy that belongs behind one `Reactorless` helper
  with tests, not inline in the driver file.
- `MAX_PLAINTEXT_FRAGMENT` is used as both the read-buffer size and the write
  chunk, and the feed chunk size `32768` (`connection.rs:1233`) is a bare
  literal, even though `limits.rs` is documented as the home of every bound.

## STR-012 - The TLS public surface

Reported by the tls-session hunter.

- `tls::` exports `HashAlg` from `crypto` (only so `ExternalPsk::with_hash` can
  be typed), `ReplayWindow` from `conn`, and both `HandshakeStatus` and `Step`
  (TYP-017).
- `peek_client_hello` is public, while its incremental counterpart
  `ClientHelloPeeker` is crate-private. So a virtual-hosting caller re-parses
  from offset 0 on every read, the quadratic case the peeker's own doc warns
  about. Either export the peeker or make `peek_client_hello` take one.

---

## PKI

## STR-013 - Make `Certificate` parse once into a typed `ParsedCert`

Reported by the tls-pki hunter, as the big rewrite with high payoff.

`Certificate` stores DER, and every accessor re-walks the TBS or the extensions
(`walk_extensions` per call, plus fresh `Vec<String>` / `Vec<Vec<u64>>`
allocations). `decode_checked` already calls every accessor once to validate,
then throws the results away. The verifier then calls `key_usage()` up to five
times per certificate (candidate, `enforce_constraints`, `check_leaf_profile`,
`LeafIssuer::from_cert`, and `check_revocation` via the issuer),
`subject_der`/`issuer_der` many times, and `basic_constraints` four times.

Move: `decode_checked` returns `ParsedCert { der, tbs ranges, subject, issuer,
serial: SerialNumber, validity: Window, spki, key, ca: CaStatus, key_usage, eku,
san: SubjectAltNames, name_constraints, policies: PolicyInfo, self_issued: bool,
critical: CriticalSet }`. The lazy `Certificate` stays as the public tolerant
view. The decisions in `consolidations.md`'s PKI entries become methods, and
the roughly 60 `map_err(|_| Error::BadCertificate)` sites in `verify.rs` go,
because a `ParsedCert` cannot fail those accessors. `verify_server_chain` and
`RootCertStore::verify_server` currently parse `chain[0]` a second time with
`Certificate::from_der(chain[0].clone())` after verification. `VerifiedChain`
should carry the parsed leaf, so hostname checking runs against the exact object
that was verified. The hunter calls this the PKI analogue of `ed029df` and puts
it first in its suggested order: most of its type and decision findings fall out
of it.

## STR-014 - Split `verify.rs`, and collapse six entry points into one `Verifier`

Reported by the tls-pki hunter.

`verify.rs` is 6,360 lines (about 1,500 of code). It holds the verification
entry points (six near-identical wrappers: `verify_chain`, `_with_crls`,
`_with_crls_verified`, `_for_purpose`, `_with_policy`, `verify_client_chain`),
key admission (`check_key`, `cert_key`, `spki_key`, `rsa_parse_policy`),
revocation (`check_revocation`), signature gating, per-position constraints,
anchor constraints, the name-constraint engine (DNS, IP, email, URI and DN
matching with RFC 4518 normalisation), hostname verification (`reference_name`,
`dns_name_matches`, PSL use), and public `impl Config` / `impl RootCertStore`
methods.

Move:
- `pki/name_constraints.rs`: the subtree matchers and
  `enforce_name_constraints`, a natural fuzz and differential target.
- `pki/identity.rs`: `ReferenceName`, `verify_hostname`, wildcard and PSL,
  which also explains why `x509/identity.rs` reaches up into
  `tls::pki::reference_name` (STR-016). `public_suffix.rs` (142 lines plus a
  generated table) is used only for the wildcard rule and belongs here too.
- `pki/revocation.rs`: CRL and OCSP evaluation together. Today
  `check_revocation` lives in `verify.rs` and stapling in `ocsp.rs`, and
  responder revocation crosses between them.
- `pki/keys.rs`: the `KeyPolicy` from BUG-002.
- One `Verifier { roots, crls, time: CheckTime, policy, purpose, limits }`
  with `.verify(chain) -> VerifiedChain`. `Search` already is this struct, and
  the wrappers are argument shuffling. `PolicyOptions` is only ever `none()`
  outside tests (`require` is `cfg(test)`), so either expose it as a real
  configuration knob or make the test-only entry point the only way in. Today
  production threads a parameter that can never be anything but the default.
- The roughly 4,800 lines of tests in one module split along the same seams,
  with the name-constraint tests next to the name-constraint engine.

## STR-015 - Carry RFC 5280 path state down the search instead of rebuilding it at closure

Reported by the tls-pki hunter.

`Search::close` runs `enforce_constraints`, `enforce_anchor_constraints`,
`enforce_name_constraints` and `check_policies` over a freshly cloned
`Vec<Certificate>` (`search.rs:326`: one clone of every certificate per closure
attempt, up to 32 closures). The constraint state (pathLen remaining, name
constraints in scope, the policy tree, EKU scope) is rebuilt from scratch at
every closure rather than carried down the DFS. `Work` holds budgets and
signature memos, while constraint state is implicit and recomputed: state split
from the behaviour that acts on it.

Move: an RFC 5280 §6.1-shaped `PathState` that `walk` pushes and pops per edge.
It (a) merges BUG-009's self-issued answers and BUG-010's two pathLen loops into
one state machine seeded by the anchor, (b) prunes dead branches early rather
than at closure, and (c) drops the certificate clones.

`Work::check_crl` identifies a CRL by `core::ptr::from_ref(crl).addr()`. It is
sound because the store outlives `Work`, and `merged_with` builds a new store per
handshake (configured plus stapled CRLs), so the identity is per verification.
An index into the store would say the same thing without pointer arithmetic.

## STR-016 - PKI dependency edges that point the wrong way

Reported by the tls-pki hunter.

- `x509/identity.rs:60` calls `crate::tls::pki::reference_name`, so the x509
  layer depends on TLS PKI. `x509/cert.rs` exports `looks_like_ip_literal` and
  `has_empty_dns_label` as `pub(crate)` helpers that `verify.rs` reaches into.
  All of these belong in one leaf hostname module (`x509::name`, or a new
  `ident` module) that both use.
- `x509/ocsp.rs` depends on `signature_registry::SignaturePolicy` and
  implements delegated-responder policy (EKU, keyUsage, CA:FALSE, validity,
  CertProfile), which is path-validation policy inside the parser area, while
  distrust and revocation for the same responder live in `tls/pki/ocsp.rs`.
  Either the whole responder decision moves into `tls/pki` (x509 parses and
  verifies a signature under a given key, and pki decides who may sign), or all
  of it moves into x509. The current split forces CON-017.
- `CertProfile` (`x509/mod.rs`) encodes role-specific critical-extension
  recognition, a PKI policy, in x509. It is a third role enum next to
  `ChainPurpose` and the implicit leaf/CA/anchor/responder roles. One `Role`
  enum in pki should drive critical-extension recognition, EKU and keyUsage
  requirements, and CA status together.
- `x509/identity.rs` holds `Ps256Signer`, a JOSE signer. It is not X.509, and
  belongs with the signing primitives or in a `jose` module.
- `check_signature_policy` returns `straumr_diagnostics::CrlRejection`, so the
  diagnostics crate's type is doing domain-verdict duty (TYP-026).

## STR-017 - `x509/cert.rs` does four jobs

Reported by the tls-pki hunter.

Its 4,116 lines hold building and issuing (`issue*`, `self_signed*`, `prepare`,
`build_tbs*`, `legacy_extensions`), parsing and accessors, name-constraint
parsing (`NameConstraints`, `NameSubtrees`, CIDR mask checks), and hostname
lexing (`looks_like_ip_literal`, `parse_ipv4`).

Move: `cert/build.rs`, `cert/parse.rs` (→ `ParsedCert`), `name_constraints.rs`
(types plus parser, shared with the pki matcher), and the hostname module from
STR-016. The issuance builders are test-CA tooling, and the hunter suggests
putting them behind a feature, since they widen the audit surface of the accept
path.

## STR-018 - `system/`: a backend enum, and a pure decision half for macOS

Reported by the tls-pki hunter.

- `decide.rs` is the right pattern (pure decisions, testable on any host), but
  only Windows uses it. macOS's verdict logic (which extras become anchors,
  `may_supply_anchor`, the leaf-anchor validity check, the OSStatus→alert
  table) is inline in `macos.rs`'s `unsafe` block and untested on CI hosts.
  Give macOS a pure `decide` half too, with the alert table under named
  constants (TYP-026). It deletes the macOS copy of the anchor rule (CON-014).
- `SystemTrust` is a cfg matrix of fields (`macos_verifier`, `verifier`,
  `roots`, `skipped`), and every method repeats the cfg ladder
  (`system_trust`, `with_system_trust`, `blocks`, `skipped`). An internal `enum
  Backend { Platform(Arc<dyn CertificateVerifier>), BuiltIn { roots, skipped }
  }` removes the ladders: Windows and macOS construct `Platform`, the others
  `BuiltIn`, and `with_system_trust` and `system_trust` match on it once.

The hunter did not review the `roots.rs` native loader's
`SSL_CERT_FILE`/`SSL_CERT_DIR`-style sources (`Sources::from_env`), and says so.

---

## Crypto primitives

## STR-019 - Move the signature-registry impls out of the primitive modules

Reported by the tls-crypto-asym hunter.

`ec/registry.rs` (661 lines) and `rsa/registry.rs` (1,130 lines) implement
`crate::signature_registry::SignatureAlgorithm`. To do so they import
`x509::{AnyPublicKey, Error, PssParams, PssRestriction, SignatureParams, oid}`
and `der::Reader`, and they encode TLS code points. So the primitives depend on
X.509 and TLS vocabulary, and the RFC 4055 key-restriction logic
(`check_pss_restriction`) sits in `rsa/`.

Move: both registries go to `signature_registry/{ec,rsa}.rs`, or under `x509/`.
`ec/` and `rsa/` then depend only on `bignum`, `hash`, `ct`, `rng` and `der` (for
their own key formats). The hunter calls this the prerequisite for BUG-003 and
BUG-004, and puts it first in its order.

## STR-020 - Put the curve boundary at the key, not on every field multiply

Reported by the tls-crypto-asym hunter.

`weierstrass::Curve` (`ec/weierstrass.rs:1021-1088`) is a `dyn` trait whose
every method takes and returns `BoxedUint`. The stack `Engine<L>` narrows on the
way in (`narrow_scalar`, `from_any`) and widens on the way out (`to_any`),
allocating per call, so every ECDSA operation on P-384 and P-521 allocates
`BoxedUint`s per field-level trait call. Consequences:
- The fast P-256 code cannot be "another `Curve`" without paying the boxing, so
  it was bolted on beside the protocol code in `boxed.rs::fixed`. That produced
  the per-operation backend choice in CON-023 and the duplicate ECDSA in
  CON-025.
- `mul_mod_n`, `add_mod_n` and `invert_scalar` are ECDSA scalar-field
  operations hung on a group trait.

Target shape: a static trait `CurveArith { type Fe; type Scalar; fn
mul_generator; fn mul_double_vartime; ... }`, implemented by
`Engine<P256Params,4>`, by `p256::P256` (the fast one) and by P-384 and P-521.
One `ecdsa::<C: CurveArith>` sign, verify and RFC 6979, and one `ecdh::<C>`. The
run-time choice is a single `match CurveId` at the key boundary (`EcKey {
P256(Key<P256>), P384(..), P521(..) }`), not a vtable. The generic-versus-fast
differential tests stay, as tests of two `CurveArith` impls against each other.

## STR-021 - Collapse the two RSA key families

Reported by the tls-crypto-asym hunter.

`RsaPublicKey<LIMBS>` (`rsa/keys.rs`) has its own `MontModulus<LIMBS>` and
`raw()` via `pow_public`. It takes no IFMA path, and has its own `RawPublic`
impl, its own validator (CON-026) and its own SPKI parser (BUG-004). The private
half was already collapsed into a "typed view over a `BoxedRsaPrivateKey`"
(`keys.rs:5-7`), but the public half was not. Production users are
`x509/cert.rs:66-699` (the fixed-width certificate builder and
`verify_signature::<LIMBS>`) and `x509/identity.rs:17`.

Move: delete `RsaPublicKey<L>` / `RsaPrivateKey<L>` and port `cert.rs`'s typed
helpers to the boxed keys. If a compile-time width is wanted for tests, make
`RsaPublicKey<L>` a `struct(BoxedRsaPublicKey)` view as the private key already
is. `rsa/encoding.rs` (964 lines) then shrinks to almost nothing.

## STR-022 - Split `rsa/boxed.rs`, and replace the PSS method explosion with one spec

Reported by the tls-crypto-asym hunter.

`rsa/boxed.rs` is 3,984 lines doing five jobs: the key types and Drop/zeroize
(`:29-163`); CRT, blinding and the private operation (`:168-730`); key
validation (`:739-870`); the sign/verify API (`:903-1660`); the PKCS#1, SPKI and
PKCS#8 codecs (`:1667-2150`); plus about 1,830 lines of tests.

The PSS method set explodes combinatorially: `verify_pss`, `_mgf`,
`_with_salt_len`, `_with_salt_len_mgf`, `_any_salt`, `_any_salt_mgf`,
`_shake`, `_shake_with_salt_len`, `_shake_any_salt`, and the same on the sign
side (`:989-1087, 1540-1617`).

Move: `rsa/key.rs` (types and validation), `rsa/private_op.rs` (CRT, Garner,
blinding; it shares state with `blinding.rs`, which should merge in),
`rsa/codec.rs` (PKCS#1 and PKCS#8 only, with SPKI going to BUG-004's owner),
and tests in `rsa/tests/`. One `verify_pss(&self, msg, sig, &PssSpec { hash:
HashId, mgf: Mgf, salt: SaltLen })` with `SaltLen = Exact(n) | DigestLen | Any`,
which is the typed form of the `Option<u32>` / `u32::MAX` sentinel that
`check_pss_restriction` uses (`rsa/registry.rs:115`).

## STR-023 - Crypto helpers in the wrong module

Reported by the tls-crypto-asym hunter.

- `ec/mod.rs:39-71 uint_from_be_hex` and `:80-92 reduce_256` are bignum
  operations (`Uint::<L>::from_be_hex_const`, `Uint::<4>::reduce_once`). The
  curve25519 and P-256 code reach into `ec::` for them.
- `ec/boxed.rs:90-109 ct_lt` and `reduce_once` on `BoxedUint` are general
  bignum operations.
- `rsa/registry.rs:159-166` recomputes a DER INTEGER's bit length by hand, and
  `boxed_curve.rs:259-270 bounded_uint` does the same scan. They belong in
  `der` (`Reader::read_unsigned_integer_bits`), which is also the place to bound
  widths before `BoxedUint::from_be_bytes` allocates. Today
  `BoxedRsaPublicKey::from_pkcs1_der_with_policy` (`rsa/boxed.rs:1682-1686`)
  allocates the full attacker-length modulus and only then checks its size.

## STR-024 - Public API that exists only under `cfg(test)`

Reported by both the tls-crypto-asym and tls-crypto-sym hunters.

Shipped public types gain and lose methods depending on the build:
- `MlKem768DecapsKey::{generate, from_bytes, from_bytes_validated, to_bytes}`
  and `MlKem768EncapsKey::{encapsulate, from_bytes, BYTES}`
  (`mlkem/mod.rs:105-224`). A downstream user who stores an ML-KEM
  decapsulation key cannot load it back, and the validated decaps loader is
  tested but not shipped.
- `BoxedRsaPublicKey::{try_new, try_new_with_policy, raw_public,
  verify_pss_any_salt*}` (`rsa/boxed.rs:923-1053`). The checked RSA constructor
  is tested but not shipped (BUG-006).
- `CtOption` and all its methods (`ct/mod.rs:183-300`), `ct_ne`,
  `conditional_swap`, `HmacDrbg::reseed` (BUG-007), `AesRounds`,
  `compress512_soft` and `clmul::supported` (x86).

Either these are API, in which case ship them (`reseed` must ship), or they are
test fixtures, in which case they belong in a `#[cfg(test)] mod fixtures` next to
their users, not on the public type. Today the shipped API looks different from
the tested one.

## STR-025 - Test-only bignum algorithms beside production ones

Reported by the tls-crypto-asym hunter.

`bignum/mod.rs:15-21` compiles `ct_inverse`, `inverse` and `prime` (483, 270 and
570 lines) only for tests, while production uses `safegcd`. If they are oracles
for safegcd, they belong in a `bignum/oracle/` test tree, named as oracles.
Otherwise, delete them. As it stands, the module list reads as three inversion
algorithms of equal standing.

## STR-026 - Replace the generic `BlockCipher` and its hidden hooks with concrete AES modes

Reported by the tls-crypto-sym hunter, as a big structural item.

`cipher/mod.rs:16-104` defines a public generic `BlockCipher` with
`encrypt_blocks`/`decrypt_blocks` (whose defaults AES overrides), a
`#[doc(hidden)] hw_aes_schedule` that returns raw round keys, and `#[doc(hidden)]
cbc_encrypt_hook`/`cbc_decrypt_hook`. Only `Aes128` and `Aes256` implement it,
plus the `Liar` in the `gcm.rs` tests (`gcm.rs:783`). The hooks exist so `Gcm<C>`
and `Cbc<C>` can reach AES-specific kernels through a generic. Because a hook is
"public and overridable", GCM treats its answer as untrusted
(`gcm.rs:56-80,314-323`) and re-checks the CPU and the schedule, spending code
and `unsafe` reasoning on a third-party implementer that does not exist. The
trait also publicly exports an AES key-schedule accessor.

Target shape: `enum AesKey { K128(Schedule128), K256(Schedule256) }` (TYP-034)
plus a `Backend` captured once that holds the capability token (CON-024), in
place of `AesBackend` plus per-call `tier()`. `Gcm` and `Cbc` concrete over
`AesKey`, monomorphised internally on NR. The fused path takes `(&Schedule<NR>,
WideAes)` directly. `fused_schedule_ok`, `hw_aes_available`, the three hooks and
the `Liar` test all disappear. If a generic block-cipher trait is wanted for
third parties, keep it minimal (`encrypt_block` only) with a separate, slow,
generic `GcmGeneric<C>`. Today nothing needs one. The hunter likens it to
`ed029df`: state carried by type instead of by flags.

## STR-027 - GHASH is split across three files by architecture

Reported by the tls-crypto-sym hunter.

`aes/wide_x86.rs` (1,595 lines) holds the x86 GHASH table (`HTable`,
`ghash_table`, `hash_blocks`), the stitched GCM kernel and its test cap. So GCM's
x86 GHASH lives under AES, while its aarch64 GHASH and stitched loop live in
`cipher/clmul.rs`, and on x86 `clmul.rs` supplies only `gf_mul`.

Target layout:

```
cipher/aes/{soft, x86, arm}
cipher/ghash/{soft, clmul_x86, pmull_arm}   (one GHASH trait/enum, one HTable type per arch)
cipher/gcm/{mod, fused_x86, fused_arm}
```

Dispatch is by the token from CON-024. The `Lanes` abstraction is good and
stays, just not inside `aes/`.

## STR-028 - Three Merkle-Damgård buffers in straumr-tls, and a fourth in straumr-proxy

Reported by both the tls-crypto-sym and proxy hunters.

- `hash/block.rs MdState<W>`, whose doc says it is for "MD4 / MD5 / SHA-1 /
  RIPEMD-160", but only SHA-1 uses it. Its function-pointer fields (`compress:
  fn`, `compress_blocks: Option<fn>`, `len_be: bool`) are run-time state for
  compile-time facts, with an indirect call per block on SHA-1.
- `hash/sha256.rs:93-236 State256`, a field-for-field re-implementation of
  `MdState<8>` with a big-endian length.
- `hash/sha512.rs`, the same with 128-byte blocks and a 128-bit length.
- `straumr-proxy/src/md.rs:7 Engine`, which carries MD4 and MD5 itself
  because `MdState` is private.

The HMAC fast-path guards ("is the state right after its pad block?":
`msg_len == 64 && block_len == 0`, and for the short path `msg_len == 64 +
block_len`) are written three times: `hash/block.rs:115,153`,
`hash/sha256.rs:160,185`, and the SHA-512 equivalent with 128 at
`sha512.rs:179-220`. A wrong answer there is a wrong MAC.

Target: one `MdBuffer<const B: usize, S: Compress>`, with block size, length
width and endianness as associated consts of the compression type. It owns
update, finalize, the HMAC fast-path guards, `zeroize` and the bulk-compress
entry. Then either MD4 and MD5 move into `straumr_tls::hash` (`hash/legacy/`,
behind a `legacy-digests` feature) built on it, sharing its test vectors and
Wycheproof harness, or `MdBuffer` is exported. Either way the proxy crate keeps
no hash code.

## STR-029 - `kdf/pbes2.rs` is a key-container format, not a KDF

Reported by the tls-crypto-sym hunter.

At 1,349 lines it is an encrypted PKCS#8 container format: DER and PEM, OIDs,
the AES-CBC and AES-GCM envelope choice, and PKCS#7 padding. It depends on
`der`, `cipher`, `hash`, `kdf::pbkdf2` and `rng`, and is consumed by
`x509/privkey.rs`, `rsa/boxed.rs` and `ec/boxed.rs`. Along the way:
- (hazard) `decrypt`, `decrypt_with_limits` and `decrypt_pem` return the
  private key as a plain `Vec<u8>` (`pbes2.rs:303,314,411`).
  `x509/privkey.rs:194` re-wraps it in `Zeroizing`, but direct public users get
  no wipe. On the CBC path, `buf` holds the plaintext. The padding check wipes
  it on failure (`pbes2.rs:704`), but on success `truncate` leaves the padding
  bytes in capacity, which a `Zeroizing` return would cover.
- `integer_to_u32_or` (`pbes2.rs:567`) is a private DER INTEGER decoder. The DER
  module should own "non-negative minimal INTEGER to u32".
- It has private constant-time helpers for PKCS#7 unpadding (CON-029).

Move: `x509/pkcs8/encrypted.rs`, or a top-level `pkcs8/`, returning
`Zeroizing<Vec<u8>>`. `kdf/` is then HKDF and PBKDF2, as its name says.

## STR-030 - `zeroize.rs` depends on `bignum` and `ct`

Reported by the tls-crypto-sym hunter.

`zeroize.rs:118` implements `DefaultIsZeroes for crate::bignum::Uint<LIMBS>`,
with an `unsafe` byte wipe justified by `Uint`'s layout, and `:134` does the same
for `ct::Choice`. A support primitive that must know the layout of an asymmetric
type is an edge pointing the wrong way. Move: those impls go into
`bignum/uint.rs` and `ct/mod.rs`. The coherence rules allow it, since the trait
is local.

## STR-031 - Secret containers have four owners, plus hand-placed wipes

Reported by the tls-crypto-sym hunter.

Side by side: `zeroize::Zeroizing<T>`; `tls::secret::Secret32`
(`tls/secret.rs:34`); `tls/crypto/schedule.rs::Secret`; dozens of hand-placed
`Zeroize::zeroize(&mut k)` calls on stack arrays (`pbes2.rs:286,369,387`,
`tls/crypto/aead.rs:67,74,81`, and in hmac, hkdf, hmac_drbg and
chacha20poly1305); two more private `wipe` helpers (`tls/crypto/aead.rs:318`,
`tls/conn/mod.rs:107`); and per-kernel vector `wipe`s, which are justified
because vector types cannot implement `Zeroize`. Hand-placed wipes are exactly
what an early `?` skips, and `pbes2.rs:348-350` explicitly reorders code to avoid
that.

Target: key material is born inside `Zeroizing<[u8; N]>` (or a `SecretKey<N>`),
and `Aes*::new`, `ChaCha20::new` and `Hmac::new` take it, so the hand wipes go.
The TLS 1.2 master secret (TYP-013), the ECDH shared secret (TYP-028) and the
WebSocket buffer discipline (STR-058) are instances of the same need.

## STR-032 - One capability-level test harness for every crypto kernel

Reported by the tls-crypto-sym hunter.

Every accelerated kernel has its own ad hoc "differential versus scalar" test,
with its own xorshift generator (`gcm.rs:603`, `sha512.rs:925`,
`hmac_drbg.rs:515`, ...) and its own `report_kernel` gate. With capability
tokens (CON-024), a single `for caps in cpu::test_levels()` harness could run
every primitive's KAT suite at every level. That is what `wide_x86::test_cap`
does for AES and GHASH only, and its own comment (`wide_x86.rs:86-90`) says the
other kernels are tested by calling them directly instead. `HmacDrbg`'s two
reference oracles (CON-025) test the same property.

---

## HTTP

## STR-033 - Move the HTTP/2 engine out of the client crate

Reported by the http-client hunter, as its headline. The server hunter's ALPN
note belongs with it.

`straumr-http/src/h2/` is a full sans-IO client and server (`Connection<Server>`,
`map_request`, `send_head`, rapid-reset budgets). It lives in the HTTP client
crate, and straumr-server does not depend on straumr-http, so the server half
has no in-family user at all, and the server cannot use it without pulling in
the whole client. `h1/mod.rs` makes the same mistake in reverse: a 50-line
re-export that publishes straumr-http-core's `ServerConn`/`ServerEvent` as
`straumr_http::h1::*`.

Move: a `straumr-h2` crate, or `straumr-http-core::h2`, next to the h1 engine it
already parses requests through (`fields::map_request` renders HTTP/2 as
HTTP/1.1 and calls `parse_request_head`). straumr-http is then only the client:
pool, session pump, redirect, decode, resume and transport. `h1/mod.rs`,
`h2::VERSION` and `h1::VERSION` (an alias of the crate version kept "for
callers") go.

The server's TLS listener refuses any configured ALPN other than `http/1.1`
(`straumr-server/src/tls.rs:329`). That is correct for the server today, but it
is a policy the TLS config cannot express itself. The server hunter notes that
if h2 server support lands, this check and the hard 505 and HTTP/1.1
assumptions move together, so they should sit next to each other.

## STR-034 - One role-parameterised h2 `Stream` with role-specific meanings

Reported by the http-client hunter.

`Connection<R: Role>` is a typestate, but `Stream` (`h2/conn/mod.rs:492`) is
shared. For the client, `responded: true` means "the head left"
(`mod.rs:2416`), and for the server it means "a response was sent". The
`priority` and `protocol` (server) and `send_length`/`response_status` (client)
fields share one struct. Move: `Stream<R::StreamState>`, or split the per-role
halves, in the spirit of `ed029df`. `client_tests.rs` and `tests.rs` sit side by
side under `h2/conn/` because the module holds both roles, and they split
naturally with this move and STR-033.

## STR-035 - `session.rs` is three jobs; normalise both engines behind one adapter

Reported by the http-client hunter.

`session.rs` (1,087 lines) is: (1) a cross-thread pipe and permit protocol
(`Capacity`, `Permit`, `Pipe`, `Incoming`, `Reservation`); (2) protocol
adaptation (`Wire::{One, Two}`, with `match self { One(..) => .., Two(..) => ..
}` in `output`, `consume`, `reset`, `begin`, `send`, `received` and `drain`); and
(3) per-exchange policy (timeouts, expect-continue, interim, upload completion,
framing re-checks). `Wire::One(Box<ClientConn>, Vec<u8>, usize)` is a bare tuple
that re-implements an output buffer the h2 engine owns internally.

Move: a `trait Engine { begin, send, poll -> ExchangeEvent, output, consume }`
with `H1Engine` and `H2Engine` adapters that emit one normalised event enum
(`Head { status, headers, framing }`, `Data`, `End`, `Interim`,
`Failed(Dispatch, kind)`). The session pump becomes protocol-agnostic. BUG-012,
CON-043 and CON-045 collapse into the adapters, and the `H1 = StreamId::ZERO`
trick (TYP-048) goes away.

## STR-036 - Extract the admission and redirect policy from `Client::follow`

Reported by the http-client hunter.

`client.rs::follow` is a 200-line loop holding a sans-IO redirect policy.
Request admissibility (scheme, userinfo, CONNECT, managed fields), loopback
pinning, default headers, limit checks, resume validation, redirect
classification (the rewrite rule, cross-origin header scrubbing,
content-header stripping, the downgrade ban, hop counting) and decode selection
are all inline. The high-level client has almost no unit tests of its policies
(one clock test in `client.rs`); redirect, admission and pool decisions are
testable only end to end.

Move: `RequestPolicy::admit(&Request, &Config) -> Result<Admitted>`, owning
BUG-013's client side, BUG-016 and TYP-046. And `RedirectPolicy::next(&Sent,
&Head) -> RedirectStep { Final, Follow(Request), Refused(reason) }`, pure and
unit-testable without a socket, which fixes TYP-051's silent fall-through and
owns CON-049.

## STR-037 - `acquire` mixes pool topology with admission and dialing

Reported by the http-client hunter.

`client.rs:221-404` takes the pool lock four times and interleaves the origin
LRU, idle eviction, dial-failure caching, per-host caps, the global semaphore
with victim eviction (it evicts an idle connection from any origin, line 333),
and the connect itself. The `Pool` type is `Arc<Mutex<HashMap<String,
Origin>>>` with all its logic in `Client`.

Move: a `Pool` type with `checkout(key, partition) -> Checkout::{
Reused(Reservation), Dial(DialTicket), Failed(Error)}` and `checkin`, with the
I/O kept in `Client`. The state then sits with the behaviour that acts on it.

## STR-038 - Two connect stacks: `Connector` and `ConnectRoute`

Reported by the http-client hunter.

`Direct` (`transport.rs:108`) and `ConnectRoute::Direct` (`route.rs:105`) both
resolve, dial and call `Target::origin`, with different error types (`Error`
versus `RouteError`) and different stage attribution. ws uses `Target { tunnel:
true }`, and the proxy implements `Connector`.

Move: make the stage a field of the one `Error` (`ConnectStage` on the connect
kinds), and implement `ConnectRoute` as a thin wrapper over `Connector`, or drop
it. This also removes BUG-019's timeout heuristic.

## STR-039 - HTTP client limits are split across three owners

Reported by the http-client hunter.

`limits.rs` holds the client caps. The h2 windows are hard-coded in
`session.rs` (`stream_window(65535)`, `connection_window(1 << 23)`, line 908).
`DEFAULT_CONNECT_TIMEOUT` lives in `socket.rs`, and `CONNECTION_ATTEMPT_DELAY`
and the DNS semaphore (16) are statics there. `STREAMS = 32` exists partly
because `uploads` uses a stack array `[H1; STREAMS]` (`session.rs:796`), so an
implementation detail caps a public limit (`validate` rejects `h2_streams >
32`).

Move: collect them in `ClientLimits` (or a separate `Tuning`), as `81fc0c9` did
for peer limits, and drop the stack-array coupling.

## STR-040 - Misplaced pieces across the HTTP crates

Reported by the http-client and http-core hunters.

- `retry_after` and `after` (instant saturation) live in `straumr-http`'s
  `request.rs` next to the error type. They belong in http-core (header grammar)
  and in `clock`, respectively.
- `request.rs` holds the error type, which should be its own module.
- `DEFAULT_TCP_KEEPALIVE` lives in the sans-IO http-core's `lib.rs`, and
  `straumr-http`'s `socket` re-exports it. It is a driver and transport
  concern, owned by the grammar crate.
- `straumr-http/src/tls.rs`'s `TlsPolicy` is used by the proxy, ws and the
  client. It is trust-policy glue that might belong in straumr-tls as a
  client-config factory, rather than in the HTTP client.

## STR-041 - Move both HTTP/1.1 engines in http-core to typestate

Reported by the http-core hunter.

`ServerConn` holds `ReqState`, `RespState`, `keep_alive`, `allow_keep_alive`,
`continue_sent`, `body_seen`, `resp_chunked`, `report_trailers` and
`preface_undecided`, plus `requests_served`. `start_response`
(`server.rs:1167-1293`) is a 120-line function that re-derives the legal
combinations each time: Failed means a GET or HEAD is synthesised from the
request line, a tunnel forces close off, `head_only` forces `Encoder::Discard`,
and so on.

Move, by phase: `Exchange { info, persistence, continue: ContinueState, body:
BodyRead }` for the request side; `ResponsePhase::{Idle, Streaming { encoder,
chunked }, Sent}`; and `Failed { request_line_is_head }` as its own variant, so
the synthesised method is not computed from a `self.info` that might be `EMPTY`.
`respond` then becomes `match (exchange, response_phase)` with no flag checks.
The hunter calls this the shape `ed029df` removed from the TLS 1.2 engine.

## STR-042 - `ClientConn` needs a per-request record

Reported by the http-core hunter.

`asked`, `upgrade_asked`, `upgrade_offer`, `keep_alive`, `idempotent`,
`req_chunked`, `waiting_continue`, `body_refused`, `interim_bytes` and
`interim_count` all describe the request being answered, and are spread across
the struct. `Queued` keeps only `asked` and `close`, and `next_queued` fills in
the rest with constants.

Move: a `RequestPlan` (method, asked, offer, close, expect, body mode) produced
by `write_request`, and a ring of `RequestPlan`s. `send_request` and
`send_pipelined` then share all their code except one guard, and CONNECT can be
excluded from the pipeline explicitly, where today it relies on CONNECT being
non-idempotent. This owns CON-042 and TYP-044.

## STR-043 - Outgoing and incoming fields are two unrelated stores

Reported by the http-core hunter.

Incoming fields are `head + [Field spans]`, read through `Headers`,
`header_list`, `header_all` and `HeaderValues`. Outgoing fields are a serialized
`Vec<u8>` of `name: value\r\n`, re-parsed by `redact::serialized_fields` for
`header_value`, `header_fields` and `without_header` (which re-serializes
everything). So `compress.rs` has to hand-roll list parsing (CON-038),
`without_header` is O(n) with a rebuild, and `redact.rs` owns the outgoing field
parser, which is the wrong module.

Move: one `FieldBlock` type (serialized bytes plus a span index) used by
`Response`, `Request` and `OwnedRequestHead`. It gives the same read API (`get`,
`all`, `list`) in both directions, and the redacting `Debug` comes with it.
`redact.rs` keeps only formatting.

## STR-044 - The proxy should drive `ClientConn` instead of re-implementing an HTTP exchange

Reported by both the http-core and proxy hunters.

`straumr-proxy/src/handshake.rs` re-implements a client exchange. It has a
hand-formatted CONNECT request (`format!`, a third HTTP/1 request serializer) with
caller headers written unvalidated. It calls `parse_response_head` with `slots`
sized by counting `\n` over the whole buffer on every head
(`proxy/handshake.rs:348`), which allocates per head; the http-core hunter
suggests the core API provide a slot-count helper or own the slots. It does
interim skipping, applies its own keep-alive rule
(BUG-014), skips 407 bodies with `ChunkedDecoder` and `State::Body(n)`, and
flattens every `HttpError` into `Error::Protocol("malformed proxy response")`.

`ClientConn` already supports CONNECT hand-off (`asked.connect` leads to
`Upgraded`, with leftover bytes in `remaining_input`), interim budgets, body
draining and `is_reusable`.

Move: rebuild the HTTP leg of the proxy handshake as `ClientConn` plus
`Request::connect(authority)`, using http-core's `h1::Request` builder, and keep
only the auth exchange and SOCKS in the proxy. That removes the proxy's sites
from BUG-013, BUG-014 and CON-035, and gives it typed errors (`HttpError` as a
source instead of `&'static str`).

## STR-045 - ws should stop carrying an HTTP head parser and host grammar

Reported by both the ws and http-core hunters.

`ws/head.rs` and parts of `ws/handshake.rs` repeat work that core's
`interpret_request` does, with slightly different rules (CON-036, CON-037).
`from_request`'s manual field loop counts `Host`, detects a body from raw CL/TE,
and so on, while core already rejects a duplicate `Host` and computes
`framing`. `ws/grammar.rs`'s `Host`, `HostPort` and `Origin` (RFC 3986/6454
parsing with the numeric-host canonicalisation rule) are not WebSocket concepts:
straumr-http (URL host checks), straumr-proxy (NO_PROXY matching, CONNECT
authorities) and straumr-server (Host routing) all need the same "is this a name
or an address" answer, and the rule "refuse `127.1` to remove the RFC
3986/WHATWG disagreement" is exactly the kind of decision that should have one
owner. `head.rs` also holds `send()`, an async write-all (`head.rs:146`) that
has nothing to do with heads and lives there only because of feature gating.

Move: `grammar.rs` and `head.rs` go into http-core, typed (see TYP-001), and ws
keeps only WebSocket-specific checks. The handshake takes
`RequestHead`/`ResponseHead` as input, with the `(name, value)` iterator entry
point kept as a thin adapter that builds them.

## STR-046 - The HTTP family speaks two vocabularies

Reported by the http-core hunter.

`straumr-http` uses `http::{Method, StatusCode, HeaderMap, HeaderName}`, and the
core uses its own `Method`, `u16` and `(&str, &[u8])`. The session layer
converts at every response (`session.rs:236`, `:598`, `:605`), and
`fields::is_credential` is applied to `http::HeaderName` strings
(`request.rs:251`, `:293`). The hunter traces BUG-012 and BUG-015 to this ad hoc
conversion.

Move, pre-1.0: choose one. Either core grows a `Status`/`Method`/`FieldName`
vocabulary that `straumr-http` re-exports, or core types implement `From` into
and out of `http` in one module.

## STR-047 - Module seams inside http-core

Reported by the http-core hunter.

- `class.rs`, `grammar.rs` and `scan.rs` are three layers over one grammar.
  `grammar.rs` is the public re-export of `scan.rs` functions under the same
  names (`is_token`, `trim_ows`, `is_host_value`, `parse_decimal`, ...).
  `scan.rs` is 1,131 lines mixing grammar predicates with `push_hex` and
  `push_decimal` (writers) and `find_byte` (SIMD-ish search). Split by role:
  `grammar` (predicates, public), `wire::write` (number and field writers),
  `memchr`.
- `message.rs` owns `Response` and also the outgoing-field validation that
  `Request` uses (`push_field`, `check_field`, `check_trailers`,
  `check_upgrade_protocol`). That validation is BUG-013's outgoing policy and
  belongs next to `fields.rs`.
- `forward.rs` implements methods on `RequestHead`, which is fine, but
  `Request::forward_from` (in `request.rs`) keeps its own drop list next to it.
  Put the whole proxy-forwarding policy (hop-by-hop, plus "rebuilt by the
  proxy": CL, host, proxy-auth) in `forward.rs` as one `ForwardPolicy`.
- `head.rs` (2,096 lines) holds the scanner, field parsing, `Version`,
  `BodyFraming`, `TargetForm`, `FieldFacts`, target validation,
  `interpret_request`, the `Headers` iterators and `RequestHead`, while
  `response.rs` holds `interpret_response`. The two interpreters should sit in
  one `interpret.rs`, sharing `scan_fields`, `transfer_framing`, `persistence`
  and the bodiless rule. That makes BUG-012, BUG-014 and CON-035 single
  functions with two callers.
- `request.rs` and `response.rs` are behind the `client` feature, but
  `response.rs` is the response parser and `message.rs` is the response
  builder, so the names are swapped relative to their contents. Rename to
  `out/request.rs`, `out/response.rs`, `parse/request.rs` and
  `parse/response.rs`, or similar.

## STR-048 - Cross-crate HTTP tests: a differential head corpus and the missing seams

Reported by the http-core and sftp/family-tests hunters.

- The agreement tests at `forward.rs:146`, `error.rs:500`, `head.rs:1844` and
  `status.rs:244` mark places where two copies exist. The `status.rs` one is
  justified (a compile-time table against the slow path). Two of the others go
  away with TYP-042 and CON-039. `lib.rs`'s per-type `Send + Sync` assertions
  are fine.
- No cross-engine test checks that core `ServerConn`,
  `ws::ServerHandshake::from_head` and the proxy's response reader agree on one
  corpus of heads. `straumr-family-tests` is the place for a differential head
  corpus run through every parser in the family, and today it would show the
  CON-036 disagreements.
- Seams the family tests miss: response heads that the server's framing rules
  produce and the client parses (chunked trailers, `Connection: close` with no
  length, a HEAD with a length). These are where the shared rules from
  `be5b631` pay off, and only a cross-crate test sees both sides. The proxy test
  covers only the happy path. Nothing checks a 407 or a refused CONNECT through
  the real `ProxyConnector` → `http::Client` error mapping, which is a
  cross-crate decision. The HTTP/2 client against an external origin is not
  covered, which the hunter expects, since the server is HTTP/1 only.

---

## Server

## STR-049 - Split the blocking driver into a transport and a sans-IO exchange engine

Reported by the server hunter, as its big item.

The crate has three HTTP/1.1 connection drivers over one sans-IO engine:
`blocking::Driver` (in `blocking.rs`, serving `blocking::Server` and
`blocking::serve_connection`); `web::drive::drive`, generic over the `Wire`
trait, serving `App::exchange`, `web::serve_connection` (through
`adapter::Socket`, which wraps a `blocking::Driver`), `web::blocking::Server`
(through `Direct`, wrapping an `adapter::Link` that wraps a `blocking::Driver`)
and `web::runtime` (through a tokio `Socket`); and `stub::collect_call`, a
third, hand-rolled loop (STR-055).

`blocking::Driver` does two jobs. One is a deadline-bounded transport
(`attempt`, `receive`, `output`, `close`, `remaining`, `left`, plus slot, drain
and phase bookkeeping). The other is an HTTP/1.1 exchange loop (`drive`,
`admitted`, `collect`, `send`, `head_error`). The web layer needs only the
first. It reaches into the private methods through `adapter.rs`, building a
`Driver` from a synthetic `Config` (CON-053), and `Link` patches
`driver.config.admission.handshake_timeout` in place (`adapter.rs:144`).

Move:
- `transport/`: a `Conn` (a `Transport` enum of Plain or Tls; `Deadlines` with
  connection total, drain and forced stop; a `Slot` handle; `Clocks`) with
  `read(deadline)`, `try_read`, `write_all(deadline)` and `close(policy)`.
  `adapter::Link`, `adapter::Socket`, `secure::Session` and the transport half
  of `Driver` collapse into it.
- `exchange/`: one sans-IO exchange state machine over `ServerConn` yielding
  `Read{deadline} / Write{bytes, deadline} / Call(head) / CollectBody /
  Close{unread}`. `blocking::Driver::drive`, `web::drive::drive` and
  `stub::collect_call` become thin interpreters of it. Every decision in
  BUG-021, CON-041, CON-050 to CON-052, CON-054 and CON-058 then has one home.
- `blocking::Server`'s simple callback API (`Decision`, `Context`) becomes one
  application of the exchange engine with a "collect then call" body mode, next
  to the web `App`'s "stream to handler" mode. Today the web layer is built on
  the simple server's private driver, which the hunter calls upside down.

The hunter likens this to `ed029df`: one engine, typestate, many drivers.

## STR-050 - `Deadline` lives in `blocking`; `clock.rs` does five jobs

Reported by the server hunter.

`blocking::Deadline` is used by `web::drive`, `web::runtime`, `tls`, `stub` and
`listener`, all through `crate::blocking::Deadline`, so the tokio driver
imports from `blocking`. `clock.rs` mixes OS timeout caps, default budgets, the
thread-local Date cache, accept backoff, and the Windows wake socket pair.

Move: `time.rs` (Deadline, `socket_attempt`, `MAX_OS_TIMEOUT`, the caps);
defaults next to the shared configs (CON-053); `AcceptBackoff` with the
`AdmissionQueue` (CON-055); and `wake_pair` with the listener's platform code.

## STR-051 - The listener carries the TLS fact twice

Reported by the server hunter.

`listener::Entry` records `tls: bool` only so that `wake()` can choose
`Shutdown::Read` over `Both` (`listener.rs:69`). `Bound { source, tls: bool }`
and `web::blocking::Place { source, tls: Option<Acceptor> }` carry the same fact
twice, and `serve_with_context` writes `#[cfg(not(feature="tls"))] tls: false`
in two places. Move: the listener source carries `Security { Plain,
Tls(Acceptor) }` once, and the registry entry asks the transport how to wake it.

## STR-052 - `web.rs` and `headers.rs` each do several unrelated jobs

Reported by the server hunter.

`web.rs` (775 lines) holds the `Body` reader and route-limit meter, the
`Incoming` packet channel reader, `Reply` construction (eight constructors
across four delivery mechanisms), `Upgrade`, the `Source` conversion to async,
`App` with CORS, dispatch, 415 and 417, `permissive_origin`, and
`decode_component`. `headers.rs` is five things: auth credentials, cookies,
CORS, SSE event encoding, and forwarded-IP walking.

Move: `body.rs` (Body, Incoming, and BlockingBody from `sync.rs`), `reply.rs`
(Reply, Source, Upgrade, with TYP-056's sum type), `app.rs` (App, Next,
dispatch), and `cors.rs` (`preflight` from `headers.rs` plus
`permissive_origin`; the CORS policy is currently split across two files).
`client_ip` with its RFC 7239 parser is a real module and belongs in its own
`forwarded.rs`, or in http-core's `forward.rs`, which already holds
`is_hop_by_hop`.

## STR-053 - Conditional-request semantics live inside `files.rs`

Reported by the server hunter.

`Meta::plan` implements RFC 9110 preconditions, ranges and validators, while
`disk::*` implements safe path traversal (openat with NOFOLLOW, device names).
The precondition and range logic does not depend on files: proxies and any
handler with an ETag need it. Move: `plan` into a `conditional.rs`, with a typed
`EntityTag { weak, opaque }` (today a `String` with `starts_with("W/")` checks in
three places) and `ByteRange`. `files` becomes one consumer.

## STR-054 - Two thread pools and a hand-rolled executor

Reported by the server hunter.

`web/sync.rs` keeps a process-global `static IDLE` pool, `web/park.rs` keeps a
per-server spare-thread pool, and `web/blocking.rs::Exec` is a hand-rolled
executor that parks connections on the poller: three concurrency mechanisms with
separate limits and lifetimes (CON-057). The global static means two `App`s in
one process share idle threads but not limits. Move: a single per-server
`Threads` service that the poller hands work to and that synchronous handlers
borrow from.

## STR-055 - Two admission loops; the stub is a fourth driver

Reported by the server hunter.

`listener::Listen::accept_loop` (poll and a wake socket) and
`runtime::Server::run` (tokio select) implement the same admission state machine
in two styles. With CON-055's sans-IO `AdmissionQueue`, they become two short
loops. Today `runtime` also cannot serve several listeners under one admission
budget, as `web::blocking::Server` can: it has a `listener: usize` field
instead, and its doc says to build one server per listener. A shared queue would
make multi-listener tokio serving a small addition.

`stub.rs` re-implements head reading, the 417, the 100-continue, the collection
limit, the error response and the fallback with its own blocking reads, and it
ignores most of `Config` (`head_errors`, `route_unknown_expectations`,
`connection_timeout`, lingering close). Once STR-049 exists, the stub should be
an `App` or exchange-engine handler (match, script, then fault injection at the
transport layer), so the fixture the other crates test against behaves like the
real server. As it stands, a client test that passes against the stub can fail
against `web::Server` (BUG-021).

## STR-056 - straumr-server re-exports http-core internals

Reported by the server hunter.

`lib.rs:42-49` re-exports about 40 http-core items, including grammar internals
such as `ChunkedDecoder`, `ChunkStep`, `RawHead` and `parse_request_head`. That
makes the server crate a second public face of http-core, and the `Send + Sync`
assertion block in `lib.rs:61` tests http-core types from the wrong crate. Move:
re-export only what a server user names, and move those assertions into
http-core.

## STR-057 - Server tests are named after drivers; the decisions want one conformance table

Reported by the server hunter, who did not read the integration tests and says
so.

The integration tests are named after drivers (`blocking.rs`, `web.rs`,
`runtime.rs`, `stub.rs`, `tls.rs`). The decisions in `consolidations.md`'s
server entries are per-exchange and should hold for every driver. Move: one
conformance table (a wire input, then the expected bytes or outcome) run against
`blocking::Server`, `web::blocking::Server`, `runtime::Server`,
`web::serve_connection`, `App::exchange` and `Stub`. BUG-021, CON-050, CON-051
and CON-054 are exactly the kinds of drift such a table catches and per-driver
files do not.

A smaller note: `web::Config::idle_buffer_bytes` is 0 by default, and with
`shrink_idle_above(0)` every keep-alive wait longer than 1 s frees the buffers,
which is probably intended. `Memory`'s `idle_read` never calls `shrink`, so
`App::exchange` cannot test that path.

---

## WebSocket

## STR-058 - Split `ws/conn.rs` along its real seams

Reported by the ws hunter.

`conn.rs` (2,762 lines) holds the receive state machine, the output queue with
automatic-frame accounting, the buffer-memory discipline
(`wipe_vec`/`move_to`/`room`/`grow`), streaming UTF-8 validation, the keepalive
clock application, `Sender`, the owned-poll adapter and the stats.

Move:
- `conn/recv.rs`: `Reader` and `poll_inner`, with streaming UTF-8 as its own
  `Utf8Stream { carry, len }` type (today three loose fields threaded through
  `push_text`).
- `conn/send.rs`: `Writer`, the output budget and automatic headroom. The
  `AUTOMATIC`/`CONTROL_HEADROOM`/`pong_at`/`data_end` bookkeeping is a
  self-contained `OutputQueue` type.
- `conn/memory.rs`: `wipe_vec`, `move_to`, `free_vec`, `room`, `grow`. This is
  a secret-hygiene buffer discipline that wants a `WipedVec` newtype whose
  `Drop` and grow paths enforce it. Today every call site has to remember, and
  the `budget:` comments are the evidence.
- `conn/lifecycle.rs`: the `Phase` from TYP-061 and the closing machine from
  CON-060.
- `conn/timers.rs`: today's `keepalive::Clock`, which is state cut off from the
  behaviour that acts on it. `Clock` lives in `keepalive.rs`, while `on_time`,
  `next_deadline` and `progress_overdue` live in `conn.rs` and reach into it
  field by field.

## STR-059 - One WebSocket driver core, two thin pumps

Reported by the ws hunter, as the largest maintainability win in the crate.

`blocking.rs` (1,050 lines) and `tokio.rs` (1,650) each re-implement the end
game: Ending, the late search, delivering close after the echo, reporting the
first write failure, "unreported" errors (CON-060). Every lifecycle fix has to be
made twice and tested twice (`blocking_driver.rs` versus `async_driver.rs`,
`closing.rs`). Move: these rules go into a sans-IO `DriverCore`, or into the
engine's lifecycle, with an action/outcome interface. The tokio waker and budget
machinery (`drive`, `Turn`, `Wakers`) and the blocking `TcpOpening` are then the
only driver-specific code.

The tokio driver also has no injectable clock (`Instant::now()`,
`tokio.rs:385`), while blocking has `from_upgraded_with_clock` and dial threads a
`Clock` through. Tokio timers are testable only with tokio's paused time. A
shared core would take `now` like the rest.

## STR-060 - A sans-IO client opening, symmetric with the server's `Acceptor`

Reported by the ws hunter.

The server has a public sans-IO `Acceptor` (bytes in, `Accepted` out). The client
has `ClientHandshake` plus `HeadReader::client` publicly, and a private
`HeadReader::upgrade` for the drivers (CON-063). Move: a `Connector`-style
machine. `ClientOpening::new(handshake, authority, target) -> request bytes`,
and `.feed(bytes) -> Pending | Opened { connection, leftover, protocol } |
Refused(Refusal) | Rejected(..)`. It also returns the `Connection` built with the
right entropy (today dial builds it a third way, `dial.rs:234`). blocking, tokio
and dial then each become about 20 lines of I/O around it, which absorbs
CON-068.

## STR-061 - `ws/handshake.rs` mixes four jobs, and `policy.rs` extends it

Reported by the ws hunter.

`handshake.rs` (1,750 lines) holds the accept-key computation, server request
validation, client request writing and response verification, and the resumable
`HeadReader`. `policy.rs` then extends `ServerHandshake` with `accept()`
(`policy.rs:589`), so the server type's behaviour is spread over two files.
Move: split by side, into `server/{request.rs, policy.rs, acceptor.rs}` and
`client/{request.rs, verify.rs, opening.rs}`, with `accept_key` in `keys.rs`,
which already claims the nonce.

## STR-062 - Four WebSocket message enums and an impossible arm

Reported by the ws hunter.

`Event<'a>` (borrowed), `Message` (owned), `Received` (data in a buffer, or
control) and `Polled` (crate-private, includes `Data`), plus the private `Kind`
mirroring `MessageKind`. `blocking::read` and `tokio::poll_recv` both carry an
unreachable arm that invents `Message::Text(String::new())` for `Received::Data`
(`blocking.rs:571`, `tokio.rs:614`), because the type does not say that
`receive(None)` cannot return `Data`. Move: make `poll_owned` two functions
(`poll_message() -> Option<Message>` and `poll_into(&mut Vec) ->
Option<Received>`) so the impossible arm disappears, and delete `Kind` in favour
of `MessageKind`.

## STR-063 - WebSocket dependency edges

Reported by the ws hunter.

- ws re-exports all of `straumr_http` (`lib.rs:126`) under `dial`, making the
  whole http surface part of ws's public API, so a breaking change in http is a
  breaking change in ws. Re-export only `TlsPolicy`, `Connector` and `Direct`.
- ws pulls `sha1` and `base64-022` from outside, while straumr-tls has its own
  SHA-1 for legacy signatures. `tests/shared_primitives.rs` ("compatibility
  vectors carried forward from the original handshake helpers") tests a
  third-party crate. Either own the 28-byte accept computation via a tiny
  shared `straumr-primitives` crate, or drop the test.
- `Limits::send_frame()` defaults to `max_frame` (`limits.rs:224`), tying
  "what this end sends" to "what this end accepts", which are two different
  peers' axes. Make the default independent.

## STR-064 - WebSocket tests are grouped by when they were written

Reported by the ws hunter.

`tests/fixes_0_10.rs` ("bugs fixed in 0.10.0"), `regressions.rs` and
`budget_audit.rs` group tests by when they were written. They belong next to the
rule they protect (frame budget, reassembly memory, message timeout). Once the
driver core (STR-059) exists, `blocking_driver.rs` and `async_driver.rs` should
shrink to I/O-pump tests, and lifecycle tests should run once against the
sans-IO core.

---

## Proxy

## STR-065 - `proxy.rs` holds four modules in one file

Reported by the proxy hunter.

It contains `Scheme`, `Credentials`, `Proxy` with Basic encoding, `Target` with
the PAC exposure rules, and host parsing (`parse_host`, `split_port`, `bare`,
`ip`). Move: `host.rs` (Host, port splitting, the loopback classifier from
BUG-016), `target.rs` (`TargetScheme`, the slot, the PAC view) and `proxy.rs`
(the scheme vocabulary from BUG-030, and `Proxy`). `Proxy::basic_authorization`
belongs with the auth schemes.

## STR-066 - Proxy auth code is scattered by accident

Reported by the proxy hunter.

`auth.rs` has the provider traits, `LoginPolicy`, `password_refused` and
`windows_account`. `digest.rs` has the generic challenge grammar plus Digest.
`handshake.rs` has a second challenge parser and the login progression, and
`http.rs` has a second login progression. `logins.rs` holds the refusal memory.

Move: an `auth/` directory with `challenge.rs` (BUG-033, or moved to
http-core), `basic.rs`, `digest.rs`, `ntlm.rs`, `sspi.rs`, `policy.rs` and
`verdict.rs` (BUG-028), with `logins.rs` holding only the shared table. The
handshake then drives an `auth::Attempt` and does not reason about Digest
staleness itself. `digest.rs:285` formats the cnonce in hex by hand next to
`crate::util::hex`, which is a harmless duplicate.

## STR-067 - The proxy `handshake.rs` holds three protocols and the drivers

Reported by the proxy hunter.

It contains the CONNECT and login exchange, SOCKS 4 and 4a, SOCKS 5, and
`poll_drive`/`drive`/`handshake_io_error`. Move: `connect.rs`, `socks.rs` and
`drive.rs`, following TYP-075. `drive` and `poll_drive` are a fine sans-IO
boundary, and keep it in their own module.

## STR-068 - `connector.rs::open` is a 140-line function with a 55-line closure

Reported by the proxy hunter.

`open` does route iteration, budget sharing, forward eligibility (CON-069), login
admission, down-marking, error precedence (BUG-031) and diagnostics. Moving
CON-069 to `forward.rs` and BUG-031's classification onto `Error` leaves `open` as
a short loop over `attempt(route) -> Outcome`. The down-proxy memory
(`Shared.down`, `mark_down`, `order`) is a separate concern and could be a
`DownList` type beside `Logins`.

## STR-069 - Proxy types owned by the wrong module or crate; routing mixed with login injection

Reported by the proxy hunter.

- `ProxyVariable` sits in `error.rs`, although it is a routing type (BUG-029).
- `Origin` is `straumr_diagnostics::ProxySettingsOrigin` re-exported, so a
  public routing type of this crate is defined by the diagnostics crate, and
  the dependency runs from proxy's API into diagnostics. Define `Origin` here
  and have diagnostics take it, or keep a mapping.
- `Resolver::lookup` mixes route choice with login injection: the `logins`
  vector, which fills credentials by `ProxyAddr`, runs after every kind. That is
  policy about credentials, not routing (and see TYP-001 for the trailing-dot
  key mismatch).

## STR-070 - Proxy tests follow the files, not the decisions

Reported by the proxy hunter.

Unit tests live in whichever file owns the code, and nothing exercises the
shared decisions across their sites. BUG-031 has no test comparing the routing
and PAC classifications, BUG-028 has none feeding the same 403/407/502 sequence
to the tunnel and forward paths, and BUG-029 has no table test putting the env
and system tables side by side. Once each decision has one owner, each owner gets
one table-driven test, and the cross-path tests go away rather than becoming
pairwise-agreement tests.

---

## SFTP and family tests

## STR-071 - Split `sftp/wire.rs` from the public surface it carries

Reported by the sftp hunter.

`wire.rs` holds the codec, plus `Attrs` and `StatVfs`/`Limits` (public domain
types re-exported from the crate root), plus `check_path` (a client rule), plus
`protocol()` (an error constructor used crate-wide). `lib.rs` makes both `wire`
and `session` `pub`. Move: `proto/` with `codec.rs` (Reader, `put_*`, `Request` /
`Message` encode and decode), `kinds.rs` (message kinds, attribute flags),
`status.rs` (TYP-080) and `extension.rs` (CON-072). `model/` with `Attrs`,
`Mode`, `Times`, `StatVfs`, `Limits`, `RemotePath`, `RemoteName` and `Handle`,
the domain types, separate from the codec. And `session.rs` as the sans-IO core,
with typed tickets (CON-073).

## STR-072 - SFTP driver-shared parts live in the wrong place

Reported by the sftp hunter.

`ssh.rs` (1,063 lines) builds the command line (its real job), defines `Tail`,
the stderr accumulator both drivers use, and defines `HostKeyLog` (a temporary
directory and a diagnostics hook). It also has `pipe_stdio`/`prepare_process`,
which `from_command` uses for non-ssh commands. `blocking.rs` and `tokio.rs` each
contain a driver (`Pipes`), process handling, local-file sinks, connect wrappers
and the public `Sftp`.

Move: `Tail` and process supervision (BUG-037) into a `process.rs`. The `ssh`
module yields an `SshLaunch { command, startup: Startup }` (BUG-038) and knows
nothing about drivers. `driver/{blocking,tokio}.rs` keep only the `Transport`
impls and the `Sftp` façades, the local-file adapters go to `local.rs`
(BUG-036), and the connect wrappers become a single generic `launch`. The hunter
finds the `shared_methods!` macro reasonable for keeping two façades in step.
Once the connect, local-file and upload-file methods move into it, almost nothing
differs per driver except `run` versus `.await`.

## STR-073 - `sftp/client.rs` mixes the operation engine with transfer algorithms

Reported by the sftp hunter.

`client.rs` (1,353 lines) holds cancellation-safe bookkeeping (`settle`,
`transient`, `closing`, `atomic`), idle and deadline accounting, single-request
operations, a pipelined download engine, a pipelined upload engine, and the
atomic-upload state machine. The atomic upload's `Phase` typestate is good, but
its outcome logic (`settle_atomic`, `Atomic::record`) is split from the `Phase`
transitions (`set_phase` calls inside `upload_atomic_inner`).

Move: `transfer/download.rs` and `transfer/upload.rs` as explicit state machines
(slots and window as data), driven by `Client`, which makes them testable without
a transport and opens the way to fuzzing the reorder logic. And `atomic.rs`
owning `Atomic` with all its transitions (`opened(handle)`, `commit_queued(id)`,
`outcome(reply)`), with the client only storing it.

## STR-074 - `sftp/limits.rs` is a grab-bag, and `OUTPUT_BUFFER` bounds nothing

Reported by the sftp hunter.

It mixes protocol bounds (`MAX_PACKET`, `MAX_HANDLE`), session bounds
(`MAX_OUTSTANDING`, `CLOSE_RESERVE`, `OUTPUT_BUFFER`), driver buffer sizes
(`IO_BUFFER`, `RECEIVE_BUFFER`, `SEND_BUFFER`, `STDERR_*`), `SessionOptions`
defaults, backoff timings and timeout validation. `OUTPUT_BUFFER` is used only as
a compaction trigger (`session.rs:159`) and bounds nothing, though its doc says
"Maximum buffered request bytes": either enforce it in `Session::queue` or rename
it. Move: each constant into the module that enforces it, keeping one table for
the real cross-module limits, as `81fc0c9` did.

## STR-075 - A dropped `RemoteFile` leaks its server handle until disconnect

Reported by the sftp hunter.

The `RemoteFile.session: u64` id comes from a global counter and is checked at
run time (`ForeignHandle`), which the hunter finds acceptable. But dropping a
`RemoteFile` leaks the server handle until disconnect, and `must_use` is the only
guard. The client already has a cleanup path (`transient`/`close_abandoned`).
Move: a drop-registered close queue, such as a shared `Arc<Mutex<Vec<Handle>>>`
drained by `settle`, which makes a leak impossible without adding a lifetime.

## STR-076 - SFTP tests: no round-trip property test of the wire model

Reported by the sftp hunter.

The `tests/common` fake server hand-encodes replies separately from `wire.rs`,
which the hunter calls good: an independent oracle. But nothing in-tree encodes
the server side from the typed model, so there is no round-trip property test
(`Request` encode → server decode, and the reverse). Move: a small `#[cfg(test)]`
or `test-support` server codec, which allows proptest round-trips without
weakening the hand-written oracle.

## STR-077 - Small SFTP smells: a dead failure value and a late limit

Reported by the sftp hunter.

- The blocking `Pipes::pump` builds `Closed(Failure { io })`, but `Client::fail`
  replaces the failure with `last_words()`. Only the `poll_failure` merge keeps
  `io`. That works, but the value built in `pump` is dead.
- `Request::encode` reports `LimitExceeded("the request is too long")` only
  after the whole body has been encoded (`wire.rs:367`). A `write_at` larger
  than `write_chunk` cannot hit it, but the public `Request::Write` with
  arbitrary data can. The hunter calls this fine, just late.

## STR-078 - The family tests depend on example files through `#[path]`

Reported by the sftp and family-tests hunter.

The ureq connector helper (`straumr-tls/examples/support/ureq.rs`) is pulled into
the family tests with `#[path]`, so tests depend on example code. If `agent()` is
the shape users are expected to copy, put it in `straumr-tls` behind the `ureq`
feature (`TlsConnector::agent()` or similar). Otherwise the family test should
build the agent inline. The WebSocket upgrade glue, which is the same pattern, is
in BUG-025. The hunter notes that nothing in the family tests belongs to sftp,
which is correct: its only cross-crate dependency is `straumr-diagnostics`.
