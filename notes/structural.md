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

## STR-003 - Per-version engine configs: a second config layer, translated four times

Reported by both the tls-handshake and tls-session hunters.

`ClientConfig` (about 240 lines, with a public builder), `ServerConfig`,
`ClientCertConfig` and `ReplayWindow` all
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
wrapper: early data, external signing, `negotiated_version`, and the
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

## STR-008 - `conn/stream.rs` is neither a real driver nor a test harness

Reported by the tls-handshake hunter.

It is `#[cfg(test)]` only, yet it declares `pub trait ConnectionIo` and `pub
struct Stream`, with test-only impls scattered at the bottom of each engine file
(`client12.rs:2432`, `server12.rs:2215`, ...). Either it is the real blocking
driver and should be compiled, or it is a test harness and belongs in the test
tree.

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
  be typed) and `ReplayWindow` from `conn`.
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

## STR-014 - Replace the engine's remaining PKI wrappers

Construct `pki::search::Verifier` with `CheckTime::At` and `ChainPurpose`
in `tls/conn/{client,client12,server,server12}.rs` and `tls/connection.rs`.
Consume the verified key and, for server authentication, the selected
issuer. Delete `verify_chain_with_crls_verified` and the free function
`verify_client_chain`. Switch engine certificate and raw key reads to
`SignaturePolicy::key_from_spki` and delete `cert_key` and `spki_key`.

## STR-016 - Move JOSE signing out of X.509

Move `Ps256Signer` from `x509/identity.rs` to a JOSE module declared in
`lib.rs` or to the RSA signing primitives. Remove its X.509 export and
update `tests/pki.rs` to use the new location.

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
impl and its own validator (CON-026). The private half was already collapsed
into a "typed view over a `BoxedRsaPrivateKey`" (`keys.rs:5-7`), but the public
half was not. Production users are the fixed-width certificate builder in
`x509/cert.rs` and `x509/identity.rs`.

Move: delete `RsaPublicKey<L>` / `RsaPrivateKey<L>` and port `cert.rs`'s typed
helpers to the boxed keys. If a compile-time width is wanted for tests, make
`RsaPublicKey<L>` a `struct(BoxedRsaPublicKey)` view as the private key already
is. `rsa/encoding.rs` (964 lines) then shrinks to almost nothing.

## STR-022 - Split the boxed RSA implementation and consolidate PSS parameters

Move key types and validation into `rsa/key.rs`, CRT, Garner and blinding
into `rsa/private_op.rs`, and the PKCS#1 and PKCS#8 codecs into
`rsa/codec.rs`. Merge `blinding.rs` into the private-operation module.

Replace the PSS method variants with a shared `PssSpec` carrying the hash,
MGF and salt policy (exact length, digest length or any length). Update
`signature_registry/rsa.rs` to consume that spec when checking key
restrictions, and migrate all callers together.

## STR-024 - Test-only RSA methods still sit on shipped key types

Move the test-only boxed RSA PSS variants and private-key helpers to test
fixtures. Coordinate the PSS variants with the shared PSS parameter API.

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
WebSocket buffer discipline are instances of the same need.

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

## STR-040 - Misplaced pieces across the HTTP crates

Reported by the http-client and http-core hunters.

- `retry_after` lives in `straumr-http/src/request.rs`. Move Retry-After
  header parsing into http-core.
- `DEFAULT_TCP_KEEPALIVE` lives in the sans-IO http-core's `lib.rs`, and
  `straumr-http`'s `socket` re-exports it. It is a driver and transport
  concern currently owned by the grammar crate.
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

## STR-046 - The HTTP family speaks two vocabularies

Reported by the http-core hunter.

`straumr-http` uses `http::{Method, StatusCode, HeaderMap, HeaderName}`, and the
core uses its own `Method`, `u16` and `(&str, &[u8])`. The session layer
converts at every response (`session.rs:236`, `:598`, `:605`), and
`fields::is_credential` is applied to `http::HeaderName` strings
(`request.rs:251`, `:293`).

Move, pre-1.0: choose one. Either core grows a `Status`/`Method`/`FieldName`
vocabulary that `straumr-http` re-exports, or core types implement `From` into
and out of `http` in one module.

## STR-048 - Cross-crate HTTP tests for framing and proxy errors

Reported by the http-core and sftp/family-tests hunters.

- The agreement tests at `forward.rs:146`, `error.rs:500`, `head.rs:1844` and
  `status.rs:244` mark places where two copies exist. The `status.rs` one is
  justified (a compile-time table against the slow path). Two of the others go
  away with TYP-042 and CON-039. `lib.rs`'s per-type `Send + Sync` assertions
  are fine.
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

Two HTTP/1.1 drivers use one sans-IO engine. `blocking::Driver` serves
`blocking::Server`, `blocking::serve_connection` and the stub. The generic
`web::drive::drive` uses the `Wire` trait for `App::exchange`,
`web::serve_connection` (through `adapter::Socket`, which wraps a
`blocking::Driver`), `web::blocking::Server` (through `Direct`, wrapping an
`adapter::Link` that wraps a `blocking::Driver`) and `web::runtime` (through a
Tokio `Socket`).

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
  Close{unread}`. `blocking::Driver::drive` and `web::drive::drive`
  become thin interpreters of it. Every decision in
  BUG-021, CON-041, CON-050 to CON-052, CON-054 and CON-058 then has one home.
- `blocking::Server`'s simple callback API (`Decision`, `Context`) becomes one
  application of the exchange engine with a "collect then call" body mode, next
  to the web `App`'s "stream to handler" mode. Today the web layer is built on
  the simple server's private driver, which the hunter calls upside down.

The hunter likens this to `ed029df`: one engine, typestate, many drivers.

## STR-052 - SSE event encoding lives in `web::headers`

Move `event` and `HEARTBEAT` from the request-header helpers to an SSE
module with the event response helpers. Update callers, including the
blocking session coverage in `straumr-server/tests/threads.rs` and the
compiled example in `straumr-server/README.md` that uses `headers::HEARTBEAT`.

## STR-055 - Document shared Tokio listener admission

The Async section of `straumr-server/README.md` still says each Tokio server
serves one listener. Describe passing an array or vector to `Server::tcp` and
using `Server::serve` with `runtime::Listener` for mixed transports. They share
admission and shutdown. Listener numbers start at `Server::listener`.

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

## STR-060 - Drive WebSocket dialing through ClientOpening

In `straumr-ws/src/dial.rs`, replace `Opening`'s separate request, handshake
and connection with `ClientOpening`. Prepare it before connecting. Keep
the fresh nonce and masking draws on the dialer's chosen source, the
proxy-credential check, the absolute upgrade deadline and the distinct
setup, refusal and response errors. Remove the dial-only `opening::upgrade`
and its separate result once the dialer shares the driver with blocking
and Tokio. Cover both dialing paths in `tests/dial.rs`.

## STR-064 - WebSocket tests are grouped by when they were written

Reported by the ws hunter.

`tests/fixes_0_10.rs` ("bugs fixed in 0.10.0"), `regressions.rs` and
`budget_audit.rs` group tests by when they were written. They belong next to the
rule they protect (frame budget, reassembly memory, message timeout).

---

## Proxy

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
shared decisions across their sites. Nothing compares the route-fallback and
PAC-fetch reachability classifications, BUG-028 has none feeding the same 403/407/502 sequence
to the tunnel and forward paths, and BUG-029 has no table test putting the env
and system tables side by side. Once each decision has one owner, each owner gets
one table-driven test, and the cross-path tests go away rather than becoming
pairwise-agreement tests.

---

## SFTP and family tests

## STR-076 - SFTP tests: no round-trip property test of the wire model

Reported by the sftp hunter.

The `tests/common` fake server hand-encodes replies separately from `wire.rs`,
which the hunter calls good: an independent oracle. But nothing in-tree encodes
the server side from the typed model, so there is no round-trip property test
(`Request` encode → server decode, and the reverse). Move: a small `#[cfg(test)]`
or `test-support` server codec, which allows proptest round-trips without
weakening the hand-written oracle.
