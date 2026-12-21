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

## CON-007 - Use registry group preferences throughout TLS negotiation

Replace the TLS 1.3 client default/support lists, the server's
`implements_group`, and the TLS 1.2 `GROUPS_12` with the codec
`NamedGroup::TLS13` and `NamedGroup::TLS12` lists. Derive the public group's
default ordering from the same registry. Have `version_plan` remove TLS 1.2
from usable versions when the group restriction admits no TLS 1.2 group.
Preserve validation's empty-list error and eliminate the late group failure
for versions accepted by the plan.

## CON-008 - Remove engine-owned suite tables and name lookups

Switch TLS 1.2 client, server, record protection and version planning to
`crypto::lookup_any_suite` and `supported_suites_for`. Remove the TLS 1.2
suite table, authentication-family enum, and per-suite key length from the
client engine. Derive TLS 1.2 key-block lengths from the typed AEAD key.
Replace the connection and client suite-name tables with the implemented
suite registry lookup. Preserve diagnostic names for legacy CBC offers and
leave signalling values outside the implemented suite enum. Keep the raw
wire codec able to round-trip unknown values.



## CON-019 - Expose one use-aware signature-policy query

In `signature_registry/mod.rs`, consolidate `permits_algorithm`, `permits`
and `permits_certificate` into a single `permits` taking the use
(`Handshake` or `Chain`) and key availability. Migrate TLS negotiation,
signing, the registry's `check_chain_signature` and remaining test callers.
Keep explicit TLS 1.2 PKCS#1 SHA-512 verification opt-in separate from
handshake advertisement.

## CON-023 - Centralize curve mappings for signing and negotiation

`x509/signer.rs` chooses the natural ECDSA hash separately for the OID
and signing. `tls/crypto/sign.rs` and `signature_registry/ec.rs` repeat
the curve-to-scheme mapping. `tls/conn/client12.rs` still uses
`NamedGroup(25)` for P-521. Give these mappings a single owner and
share natural-hash signing across the callers, retaining the registry's
separate permissions for other hash/curve pairs.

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

## CON-028 - Make Choice::declassify the only production boolean conversion

Migrate the remaining `bool::from(Choice)` verdicts in `tls/conn/` and
`tls/crypto/`, plus the HMAC example. Then remove the production
`From<Choice> for bool` impl in `ct/mod.rs`. Keep raw bit extraction
internal and restricted to branchless masks and bit packing.

## CON-033 - Use shared Finished and binder MAC handling in the engines

For TLS 1.3, route Finished checks through `crypto::verify_finished` and
binder MACs through `HashAlg::hmac`, preserving binder-specific error and
length checks. Consolidate the TLS 1.2 Finished checks around the TLS 1.2
PRF output and preserve constant-time comparison and the existing errors.

---

## HTTP

## CON-038 - Share HTTP list splitting in the CORS reader

`straumr-server/src/web/cors.rs` splits `Access-Control-Request-Headers`
by comma and rejects empty members. Preserve that rejection and the
single-field check when sharing the HTTP list walker. The ordinary HTTP
iterator skips empty members.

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

## CON-041 - Share refusal status and serialization across HTTP and WebSocket

`HttpError::status()` is optional. Both `straumr-http-core/src/out/response.rs`
and `straumr-server/src/exchange.rs` choose 400 when it is absent. Give peer
errors a total status mapping in core and migrate those callers together.

`straumr-ws/src/server/acceptor.rs::write_refusal_head` substitutes "Client
Error" or "Server Error" for an unknown reason phrase where core emits an
empty phrase. Use a common refusal writer in core.

## CON-048 - Centralize HTTP client ALPN offers and protocol selection

In `straumr-http/src/transport.rs`, derive the offer and negotiated protocol
from one `Protocol` mapping. Preserve HTTP/1.1 fallback when ALPN is absent.
Both TLS clients check the selection against the configured TLS offer.
`straumr-http/src/tls.rs` also checks the HTTP caller's offer, which a
custom config factory can change. Retain that guarantee when consolidating
the checks and test a factory returning a different offer.

---

## WebSocket

## CON-062 - Share web scheme defaults between WebSocket and proxy routing

`straumr-ws/src/url.rs` uses `Transport::default_port` for WebSocket URLs,
Origin and Host checks. `straumr-proxy/src/target.rs` independently picks
80 or 443 in `Target::pac_url` and groups the same schemes for routing in
`TargetScheme::slot`. Share the HTTP, HTTPS, WS and WSS transport and port
mapping in `straumr-http-core`. Preserve the proxy's fallback for other
schemes and its suppression of secure paths in PAC URLs.

---

## SFTP
