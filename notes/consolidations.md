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

## CON-010 - Whether a configuration is plain X.509 with no alternate trust inputs

Reported by the tls-session hunter.

Sites: `prepare_client` (`x509`, `anonymous_client`, `own_verifier`;
`connection.rs:282-293`) and `Config::validate`'s platform-conflict check
(`config.rs:816-825`). Each enumerates its own subset of the same fields:
cert-type preferences, raw public keys, external PSKs and the verifier.

Owner proposed: `Config` methods `trust_inputs() -> TrustInputs` and
`is_anonymous_client()`, or `CertTypePreference::is_x509_only()`, computed once
and stored in `VersionPlan` (which is already cached per config).

## CON-013 - What server-certificate verification consists of: resumption re-implements it

Reported by the tls-session hunter.

`ResumptionSession::valid` calls `pki::verify_chain_with_crls_verified`,
`verify_hostname` and `check_stapled_ocsp_for_issuer` directly. It
re-implements a slice of the engines' verification sequence (chain, then name,
then staple) and re-parses `chain.first()` from DER on every resumption.

Owner proposed: a `pki::verify_server(config, chain, name, staple, time)`
called by both the engines and resumption.

## CON-019 - Expose one use-aware signature-policy query

In `signature_registry/mod.rs`, consolidate `permits_algorithm`, `permits`
and `permits_certificate` into a single `permits` taking the use
(`Handshake` or `Chain`) and key availability. Migrate TLS negotiation,
signing, the registry's `check_chain_signature` and remaining test callers.
Keep explicit TLS 1.2 PKCS#1 SHA-512 verification opt-in separate from
handshake advertisement.

## CON-023 - Curve facts and the curve backend are restated outside `CurveId`

Reported by the tls-crypto-asym hunter.

| Question | Sites |
|---|---|
| Widest order length | `ec/boxed.rs:665 MAX_ORDER_LEN = 66` (pairwise test at `:670`). The comment claims "curve parameters are not `const`", but `CurveId::params()` is a `const fn` (`ec/curves.rs:35`) and contains `order_len`, so this can be a `const` fold over `ALL` |
| Field and order byte lengths | `Params.field_len`/`order_len` literals (`curves.rs:44-83`), checked against `p`/`n` by a test |
| Natural hash for a curve | `x509/signer.rs:181-183` (OID) and `:215-217` (sign); `SigningKey::sign` in `tls/crypto/sign.rs` |
| Curve → TLS scheme | `SigningKey::schemes` in `tls/crypto/sign.rs`; the `strict_ecdsa_entry!` table in `signature_registry/ec.rs` |
| Curve → TLS NamedGroup | `tls/conn/client12.rs:613-615`, where P-521 is the magic `NamedGroup(25)` |
| Curve → OID | `curves.rs:119-126`, which is the owner |

None disagree yet.

The arithmetic backend is also chosen per operation. `ec/boxed.rs` asks
whether the curve is `CurveId::P256` independently in `derive_public_key` (`:374`),
`verify_prehash` (`:473`), `sign_prehash_inner` (`:609`) and `diffie_hellman`
(`:1156`). A fifth operation added later would silently take the generic path
for P-256. Separately, `CurveId::curve()` (`curves.rs:91`) returns the generic
`Engine` for P-256, so "the P-256 engine" means two different objects depending
on the entry point.

The explicit-parameter path (`CurveId::from_ec_parameters_der` in `ec/parameters.rs`) compares
freshly built `BoxedUint`s for every curve on every call, where comparing
`params()` hex would do. The hunter calls this minor.

Owner proposed: `CurveId`, or a `const CurveInfo` table indexed by it, owning
`order_bits`, `order_len`, `field_len`, `oid`, `named_group`, `natural_hash:
HashId` and `tls_scheme`. All of these are `const`, so every pairwise test
becomes a `const` assertion or disappears. Add one `sign_with_natural_hash(&key,
msg)`. `CurveId::curve()` returns the dispatching backend. See the `CurveArith`
entry in `structural.md`.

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

## CON-025 - ECDSA signing and verification equations are duplicated

The fixed P-256 and generic paths in `ec/boxed.rs` still implement the
signing and verification equations independently, including the signing
checks for zero signature components. Consolidate those operations over the
arithmetic interface proposed by the `CurveArith` entry in `structural.md`,
preserving the fixed-width P-256 path and the differential tests.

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

---

## HTTP

## CON-038 - Share HTTP list splitting in proxy and CORS readers

- `straumr-proxy/src/handshake.rs` tracks quoted strings and escapes in
  `Fields::offers`. Use the response head's `header_list` for the split.
  Authentication still owns challenge boundaries and parameter parsing.
- `straumr-server/src/web/cors.rs` splits `Access-Control-Request-Headers`
  by comma and rejects empty members. Preserve that rejection and the
  single-field check when sharing the walker. The ordinary HTTP iterator
  skips empty members.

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

## CON-048 - Which ALPN the server may pick, and what it means

Reported by the http-client hunter.

`tls.rs:136-141` rejects a protocol outside the offer. `transport.rs:243-246`
maps it to `Protocol` and rejects unknown values again, spelling `b"h2"` twice
(`transport.rs:238-246`). straumr-tls exports only `ALPN_HTTP_11`.

Owner proposed: `Protocol::alpn()` and `Protocol::from_alpn()`, plus a
TLS-layer guarantee that the result is in the offer (which straumr-tls should
enforce itself, if it does not already).

## CON-051 - Unknown `Expect` → 417 in the blocking driver and web app

`blocking::Driver::drive` answers 417 unless `route_unknown_expectations` is
set, including for the stub. `web::App::dispatch` always answers 417.

Owner proposed: the engine. `ServerConn` emits the 417 as a policy outcome
(`ServerEvent::Refuse(status)`), or exposes `head.expectation() -> Expectation
{ None, Continue, Unknown }` and a single `refusal()` helper.

## CON-053 - Connection-level config and defaults, chosen per driver

Reported by the server hunter.

Two `Config` structs repeat `clocks`, `limits`, `head_timeouts`,
`connection_timeout`, `write_timeout`, `linger_timeout` and `linger_bytes`
(`blocking.rs:147`, `web/drive.rs:13`), with different defaults:
- head budget 10 s versus 30 s, and idle `None` versus 60 s;
- body limit `Limits::new()` versus `u64::MAX`;
- keep-alive `ConnectionPolicy::Close` versus `keep_alive: true`;
- `Admission::max_pending` 0 in `blocking::Config` (`blocking.rs:201`) versus
  16 in `web::blocking::Server` and `runtime::Server`;
- `TcpOptions`: none for both blocking servers, keepalive plus a 90 s user
  timeout for `runtime::Server` (`runtime.rs:297`).

`adapter::transport()` (`adapter.rs:19`) copies clocks, deadlines, the read slice
and linger budgets from the web config into a blocking config and takes
`..Config::default()` for the rest. `Link::plain` patches in `drain_timeout`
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

## CON-056 - What counts as the peer having gone, per transport

Reported by the server hunter.

`blocking/context.rs:134` (plain): `PROBE_READS` nonblocking reads, where 0
means gone and data is discarded. `tls/stream.rs:169` (TLS): the same loop
through the TLS record layer, with `UnexpectedEof` also meaning gone. They share
constants but decide separately.

Owner proposed: one `probe(read_now: impl FnMut(&mut [u8]) ->
io::Result<Option<usize>>)` that takes the transport's try-read.
`Endpoint::try_read` and `tls::Stream::try_read` already have that shape.

---

## WebSocket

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

## CON-066 - Two URL parsers kept in step by a run-time agreement check

Reported by the ws hunter.

`WsUrl::read` (its own parser) and `straumr_http::Url::parse` (WHATWG).
`dial::http_url` (`dial.rs:341`) runs both and refuses the request when host or
port differ (`ParserDisagreement`), and a unit test covers a few vectors.

Owner proposed: one parser. Either `straumr_http::Url` learns `ws`/`wss` and
`WsUrl` becomes a thin view (scheme, authority, origin-form target with the raw
bytes kept), or `WsUrl` produces the connector `Target` directly without a
second parse.

---

## SFTP
