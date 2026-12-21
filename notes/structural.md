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

`tls/connection/translate.rs` still translates `Config` into four engine
configs (`ClientConfig`, `ClientConfig12`, `ServerConfig`, `ServerConfig12`,
each with its own builder re-spelling ALPN, CRLs, verification time, record
size limit, cert-type preferences, key log, clock and signature policy).

Move: one `EngineCommon` holding the configured common inputs, built once per
`Config` and embedded by the four engine configs, which keep only their
version-specific fields; engines read `config.common.*` and the per-engine
builders for those fields go (the `conn/mod.rs` tests build engine configs
through them and move with it). Store configured inputs, not effective
settings, or project per role/version: clients run `client_verifier` (the
platform adaptor replaces the hook), servers clone the hook; clients use
`Config::roots` while servers take roots and requiredness from `client_auth`
(absent differs from empty); clients carry the raw suite restriction into the
offer while servers project it onto their version's supported set, keep
`None` apart from a restriction with no usable match, and the 1.2 server's
`supports_tls13` reads the original restriction.



## STR-005 - `config.rs` reaches into the connection translator for suite rules

`connection.rs` is now `tls/connection/` (facade, engine trait, selectors,
translate, resumption, tests). What remains: `Config::version_plan` calls
`connection::translate::restriction_allows_tls12/13`, and the suite name
table (`cipher_suite_name`) sits in the facade. Both belong to the suite
registry (CON-008); moving them there removes the config-to-connection edge.


## STR-006 - `common.rs` mixes the record core with the TLS 1.3 handshake core

Peer authentication left `common.rs` for `conn/peer.rs`. The record-layer
half (`RecordBuffers`, `HandshakeReassembly`, `ReceiveBudget`, the record
parts of `ConnectionCore`) still shares the file with the TLS 1.3 handshake
core and `drive13`.

Move: a `conn/records.rs`, with `record12.rs` and a `record13.rs` (the
current record parts of `ConnectionCore`) as siblings.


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

## STR-013 - Use the verified leaf in the TLS engines

In `tls/conn/client.rs`, `client12.rs` and the resumption check in
`tls/connection.rs`, call `VerifiedChain::verify_hostname` on the selected
path. The free `verify_hostname` reads SANs from a separate lazy
`Certificate`. Remove that second read and keep the parsed serial for
stapling, including the later TLS 1.2 CertificateStatus message. Preserve
the independent SPKI read for configurations that skip path verification.

## STR-016 - Move JOSE signing out of X.509

Move `Ps256Signer` from `x509/identity.rs` to a JOSE module declared in
`lib.rs` or to the RSA signing primitives. Remove its X.509 export and
update `tests/pki.rs` to use the new location.

---

## Crypto primitives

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

## STR-022 - Consolidate RSA-PSS parameters

Replace the PSS method variants in `rsa/key.rs` and `rsa/fixtures.rs` with
a shared `PssSpec` carrying the hash, MGF and salt policy (exact length,
digest length or any length). Update `signature_registry/rsa.rs` to consume
the spec when checking key restrictions and migrate the TLS, X.509 and
test callers together.

## STR-024 - Remove the remaining test-only methods on boxed RSA private keys

`rsa/fixtures.rs` still implements `generate` and PSS signing variants on
`BoxedRsaPrivateKey`. Move generation to a fixture function and update
`tls/tests_options.rs` and RSA tests. Migrate the signing fixtures with
the shared PSS parameter API, including the registry and X.509 tests.

## STR-029 - Move encrypted PKCS#8 out of kdf and guard returned plaintext

Move `kdf/pbes2.rs` to the PKCS#8 container layer. Return
`Zeroizing<Vec<u8>>` from `decrypt`, `decrypt_with_limits` and `decrypt_pem`
so direct users retain the wipe guard. Remove the conversions to plain
vectors at the return boundary and the rewrapping in RSA, EC and
`x509/privkey.rs`. Migrate module paths and tests together.

## STR-031 - Unify key storage at the cipher, HMAC and TLS boundaries

`tls/secret.rs` and `tls/crypto/schedule.rs` own separate secret containers.
The AEAD and connection layers have private wipe helpers. Use shared
wipe-on-drop storage while keeping the length and purpose constraints
of TLS secrets. Move HMAC key scratch and TLS record keys under guards
before fallible work, and migrate AES, ChaCha20 and HMAC constructor
contracts with their callers. Vector kernel wipes still need their
architecture-specific implementations.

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

## STR-040 - Move Retry-After parsing and TCP keepalive defaults

- Move Retry-After value parsing from `straumr-http/src/request.rs` into
  `straumr-http-core`, alongside HTTP dates. Keep the HeaderMap lookup and
  wall-clock conversion in the client.
- Move `DEFAULT_TCP_KEEPALIVE` out of `straumr-http-core/src/lib.rs` into
  transport code. Update the re-export in `straumr-http/src/socket.rs` and
  the direct use in `straumr-server/src/web/runtime.rs` together.

## STR-044 - Preserve the HTTP error for malformed CONNECT response heads

`straumr-proxy/src/handshake/connect.rs` still maps malformed response
heads from `ClientConn::poll` to `HttpViolation::MalformedResponse`. Carry the
original `HttpError` through `ProxyViolation::HttpResponse` and expose it as
the error source. Update the response corpus in
`straumr-family-tests/tests/family.rs` to check the specific parse failures
and distinguish them from an unsolicited upgrade. Remove the two generic
head categories together with this migration.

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

## SFTP and family tests

## STR-076 - SFTP tests: no round-trip property test of the wire model

Reported by the sftp hunter.

The `tests/common` fake server hand-encodes replies separately from `wire.rs`,
which the hunter calls good: an independent oracle. But nothing in-tree encodes
the server side from the typed model, so there is no round-trip property test
(`Request` encode → server decode, and the reverse). Move: a small `#[cfg(test)]`
or `test-support` server codec, which allows proptest round-trips without
weakening the hand-written oracle.
