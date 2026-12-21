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

## CON-024 - "May this kernel run on this CPU?" is answered per module, as a bool

Reported by both the tls-crypto-asym and tls-crypto-sym hunters. The sym
hunter tags it a hazard.

Since the hunt, probing is centralised: `cpu.rs` computes one cached
`Features` and exports accessors (`cpu::avx2()`, ...), and the kernels no
longer call `is_x86_feature_detected!`. What remains open is the rest: each
module still composes its own bool conjunction, and there are no tokens. The
site list below is from the hunt; paths have moved (`cipher/aes/wide_x86.rs`
is `cipher/wide_x86.rs`, `gcm.rs` is `cipher/gcm/mod.rs`, the digests are
under `hash/`) and line numbers are stale.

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

---

## HTTP

## CON-039 - Hop-by-hop membership is kept twice and held together by a test

Reported by the http-core hunter.

`straumr-http-core/src/forward.rs` has `is_hop_by_hop` (a linear scan of the
`Connection` options) and `ForwardPolicy::contains` (a sorted binary search).
Their agreement is pinned by `test_hop_by_hop_set_agrees_with_is_hop_by_hop`.
Owner proposed: keep `ForwardPolicy` only, with the public
`is_hop_by_hop(name, options)` building the set once or taking a
`&ForwardPolicy`.

The same pattern applies to `fast_field` and `parse_field`
(`parse/scanner.rs`).
That duplication is deliberate for speed, and the hunter considers the agreement
test a reasonable price there. It is still two parsers of the field-line
grammar, so it should be fuzzed differentially, not only property-tested.

---

## SFTP
