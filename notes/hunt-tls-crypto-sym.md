# Structural hunt: tls-crypto-sym

Scope: `crates/straumr-tls/src/{cipher,hash,kdf,ct,rng}/`, `cpu.rs`, `zeroize.rs`.
I followed questions into `tls/crypto/`, `tls/conn/`, `ec/`, `x509/` and
`straumr-proxy/src/md.rs` where a decision crosses the boundary.

**What I read.** I read every module head, all dispatch and selection code, the
AEAD and mode wrappers, HMAC, HKDF, HMAC-DRBG, PBES2, `ct/*`, the `rng` OS
backends, and the dispatchers and entry points of `wide_x86.rs`.

**What I only skimmed or did not read.** I did not read the SIMD kernel bodies:
the ChaCha20 AVX2, AVX-512 and NEON kernels, the Poly1305 IFMA and AVX2 kernels,
`keccak_x4`, the SHA-NI and ARM bodies in `sha_hw`, or the generic `Lanes`
kernels in `wide_x86`. I did not read `sha3.rs`, `shake.rs`, `keccak.rs`,
`pbkdf2.rs` past its head, `nist_kat.rs`, the volatile section of `zeroize.rs`,
or the internals of `linux_getrandom.rs`. I ran nothing.

Severity tags: **[bug]** observable wrong behaviour; **[hazard]** correct today
but one edit away from a wrong accept or a leak; **[struct]** organisation;
**[perf]** performance.

---

## 0. Top findings

1. **[struct] `BlockCipher` is a generic trait with exactly one family of
   implementers (AES), and it carries three AES-only hidden hooks.** The GCM
   mode then spends code and `unsafe` reasoning checking answers from a
   "third-party implementer" that does not exist. The only other implementer
   is the `Liar` in the `gcm.rs` tests. Make the modes concrete over AES with a
   typed key schedule (section 3.1).
2. **[hazard] "May this kernel run on this CPU?" is answered per module, by a
   free `bool` predicate plus an `unsafe fn` whose contract is "the caller
   checked".** About 15 predicate sites exist, some combining features ad hoc.
   One of them is copied into a test (`sha512.rs:916/921`). The only proof
   token, `wide_x86::Tier`, is a plain mintable enum, so every dispatcher
   re-runs `detect()` to distrust it. `cpu.rs` should mint unforgeable
   capability tokens (section 2.1).
3. **[bug] The per-key record limits disagree between TLS 1.2 and TLS 1.3.**
   TLS 1.3 uses `MAX_RECORDS_PER_KEY = 1 << 23` for every AEAD
   (`tls/crypto/aead.rs:92`). TLS 1.2 uses 2^24.5 for GCM and `u64::MAX` for
   ChaCha (`tls/crypto/aead12.rs:53-66`). No single owner answers "what is the
   safe usage limit of this AEAD". The answer belongs on the AEAD algorithm
   (section 2.3).
4. **[struct] RFC 6979 is three hand-written copies of HMAC-DRBG**
   (`ec/ecdsa.rs:36`, `ec/boxed.rs:167`, and the real `rng/hmac_drbg.rs`).
   RFC 6979 §3.2 *is* HMAC_DRBG instantiate, generate, and on retry update.
   The two EC copies re-key from scratch on every HMAC, and they hand-roll the
   K/V wiping (section 2.4).
5. **[bug] `HmacDrbg::reseed` is `#[cfg(test)]`**
   (`rng/hmac_drbg.rs:151-169`). The public type's documentation, its
   `RngError::Unavailable` contract and its panic message all tell callers to
   "call reseed()". In a production build no such method exists, so a DRBG
   that reaches its reseed interval is dead for good.
6. **[hazard] There are three ways to turn a `Choice` into a `bool`, and the
   one that documents intent is the minority.** `Choice::declassify()` is the
   documented path. Next to it sit the public `From<Choice> for bool` and
   `unwrap_u8()`. Dozens of production verdicts use `bool::from` (every
   Finished check in `tls/conn/*`, RSA EMSA, EC point checks). The "public by
   specification" marker therefore covers only part of the crate, and nothing
   enforces it (section 2.6).
7. **[struct] `kdf/pbes2.rs` (1349 LOC) is not a KDF.** It is an encrypted
   PKCS#8 container format: DER and PEM, OIDs, AES-CBC and AES-GCM envelope
   choice, and PKCS#7 padding. It has its own constant-time helpers and its own
   DER-INTEGER decoder. It also returns the decrypted private key as a plain
   `Vec<u8>`. It belongs next to `x509/privkey.rs` (section 3.4).
8. **[perf] The declared deployment CPU (Sandy Bridge: SSE4.2, AES-NI,
   PCLMULQDQ, AVX, no AVX2) gets a vector path only for AES and GHASH.**
   ChaCha20, Poly1305, SHA-256, SHA-512, SHA-1 and Keccak all fall to scalar
   code there, because every non-AES kernel is gated on AVX2, AVX-512, SHA-NI
   or BMI. `cpu.rs` does not even export `avx()` or `sse41()` probes
   (section 4).

---

## 1. Axes that should be types

### 1.1 AES key schedule as `(&[u8], usize)`
`BlockCipher::hw_aes_schedule(&self) -> Option<(&[u8], usize)>`
(`cipher/mod.rs:84`) passes round keys and the round count as a bare tuple.
That forces the "is this a valid AES schedule" check to be re-answered at every
consumer:

- `aes/mod.rs:62,75,88,104`: `assert!(matches!(NR, 10|14) && rk.len() >= 16*(NR+1))`, in each of the four dispatch helpers.
- `gcm.rs:62`: `fused_schedule_ok`.
- `wide_x86.rs:1293`: `check::<NR>`.
- `wide_x86.rs:647,752,859,1150`: `debug_assert!`s.
- `wide_x86.rs:1402-1406`: `match nr { 10 | 14 | _ => panic }`.
- `aes_arm.rs:40`: `debug_assert!`.

**Type:** `struct Schedule<const NR: usize>([u8; 16*(NR+1)])`. Stable const
generics cannot express that length directly, so use two concrete types
`Schedule128([u8;176])` and `Schedule256([u8;240])` behind a sealed
`trait AesSchedule { const NR: usize; fn bytes(&self) -> &[u8; ...] }`. Every
assert above then becomes unconstructible, and the runtime `nr: usize` in
`gcm_crypt` goes away.

### 1.2 CPU capability as `bool`
See 2.1. The run-time facts ("this CPU has AES-NI+PCLMUL+SSSE3", "AVX-512F")
travel as `bool`s from `cpu::*()`. They are turned into `unsafe` calls with
`// SAFETY: guarded by ...` comments. Zero-sized tokens with private
constructors, minted only by `cpu.rs`, would make "called the kernel without
checking" a compile error and remove most of the `unsafe` at call sites.

### 1.3 `wide_x86::Tier` is a proof that anyone can forge
`pub(crate) enum Tier { Xmm, Ymm, Zmm }` (`wide_x86.rs:49`) is documented as
"the proof the wide kernels may run" (`gcm.rs:102`). Any crate code can write
`Tier::Zmm`, so each of the five dispatchers re-runs `detect()` and compares
`t as u8 <= max as u8` (`wide_x86.rs:1305,1324,1336,1353,1383`). This is
deliberate re-checking of an answer that could have been unforgeable. Give
`Tier` a private field (`struct Tier(TierKind, PhantomData<*const ()>)`, minted
only by `tier()`). The `detect()` calls then become dead weight, and a
`Tier` is a real witness.

### 1.4 GCM state: `ghash_hw: bool` + `tier: Option<Tier>` + `hpow` zeroed-when-unused
On x86_64, `Gcm` stores `ghash_hw` and `tier` (`gcm.rs:93,104`), and
`ghash_hw == tier.is_some()` always holds (`gcm.rs:128`). `hpow` is all zeros
when hardware is absent. `ghash_bulk` still has a `None` arm for an impossible
state (`gcm.rs:166`).

**Type:** `enum Ghash { Soft { h: u128 }, Clmul { tier: Tier, htab: HTable } }`,
with the aarch64 variant carrying its own table. This is the same typestate
move `ed029df` made for the engine state.

### 1.5 AEAD nonce, tag and key
- **Nonce.** `Gcm::encrypt` takes `nonce: &[u8]` of any length, running the
  GHASH-derived `J0` path for anything that is not 12 bytes (`gcm.rs:194-210`).
  ChaCha20-Poly1305 takes `&[u8; 12]`. Every production caller passes 12 bytes
  (the TLS 1.3 and 1.2 crypters, tickets, PBES2). The arbitrary-length path
  exists for test vectors only. A `Nonce96` type on both AEADs, with the
  variable-length path behind an explicit `Gcm::encrypt_with_long_nonce`,
  removes `AeadError::InvalidNonceLength` from production entirely.
- **Tag.** The tag is a bare `[u8; 16]` everywhere. `aead12.rs:89` has its own
  `TAG_LEN = 16`, and `pbes2.rs:356-363` has a literal `16`.
- **Key.** Keys are `&[u8; N]` into the ciphers, but
  `tls/crypto/aead.rs:61 Aead::from_key(alg, key: &[u8])` slices `key[..16]`
  or `key[..32]`. It panics on a short key, silently ignores trailing bytes,
  and the length is decided by `alg` (see 2.2). A typed key per algorithm
  (`AeadKey::Aes128([u8;16])`, ...), produced by the key schedule, removes the
  slicing.

### 1.6 The Poly1305 one-time key as `[u8; 32]`
`Poly1305::new(&[u8; 32])` is public and `Poly1305` is `Clone`. The
"single-use" invariant (`poly1305.rs:15`) lives only in prose.

**Type:** a `OneTimeKey` that `Poly1305::new` consumes by value, minted only by
`ChaCha20Poly1305::poly_key`. That makes "MAC two messages with one key" much
harder to write. The public `Poly1305` is otherwise unused outside
`chacha20poly1305.rs`, the tests and the wycheproof harness.

### 1.7 The HKDF PRK as `D::Output`
`hkdf_expand::<D>(prk: &D::Output, ...)` (`kdf/hkdf.rs:42`) takes any digest
output as a PRK: a transcript hash, a Finished value, a raw digest. A
`Prk<D>` newtype returned by `hkdf_extract` (plus an explicit
`Prk::from_secret` for TLS's derived secrets) would name where it came from.
`tls/crypto/schedule.rs` already has its own `Secret` type, so the natural move
is for `Prk<D>` to *be* the schedule's `Secret` input.

### 1.8 `RngError::Unavailable` conflates four outcomes
`RngError { Os(i32), Unavailable }` (`rng/mod.rs:42`). `Unavailable` currently
means four different things:

- HMAC-DRBG reseed interval exhausted (`hmac_drbg.rs:191`);
- Windows `ProcessPrng` returned 0 (`rng/mod.rs:320`);
- the wasm host reported success but did not write the buffer, after the
  precise `FillError::Unwritten(&'static str)` was thrown away
  (`rng/wasm.rs:86`);
- Linux `getrandom` returned a bad count (`rng/mod.rs:214`).

A caller cannot tell "reseed me" (recoverable) apart from "the OS source is
broken" (fatal). Split it into `ReseedRequired`, `HostUnwritten(kind)` and
`ShortRead`, with `Os(i32)` kept.

### 1.9 PBES2 cipher choice and IV as a tuple
`parse_cipher_algid -> (CipherChoice, Vec<u8>)` (`pbes2.rs:502`). The IV length
is then re-validated per arm (`pbes2.rs:353,375`). A
`CipherParams::{Aes256Gcm{nonce:[u8;12]}, Aes256Cbc{iv:[u8;16]}}` parsed once
makes the per-arm length checks unconstructible.

### 1.10 Prose-only failures
- `ChaCha20Poly1305::encrypt` panics with `.expect("ChaCha20 input too long")`
  (`chacha20poly1305.rs:122`), and `decrypt` with `panic!("{e}")` (`:177`).
  `Gcm` instead has a curated `reject()` (`gcm.rs:435`). The two AEADs answer
  "how do the infallible forms fail" differently.
- The TLS `Aead::decrypt` returns `bool` (`tls/crypto/aead.rs:47`), which
  collapses `AeadError` (InputTooLong versus TagMismatch). This is fine for
  TLS, but a typed result would cost nothing.

---

## 2. Decisions made in more than one place

### 2.1 "May kernel K run on this CPU?"
**Sites:**

- `clmul.rs:27` (`pclmulqdq && sse2 && ssse3`, test-only on x86) and `clmul.rs:32` (aarch64 `aes && neon`);
- `wide_x86.rs:57` `detect()` (`sse2 && ssse3 && aes && pclmulqdq`, then `avx2 && vaes && vpclmulqdq`, then `avx512f && avx512bw`);
- `aes/mod.rs:38` `detect_backend` (`aes` only);
- `gcm.rs:71` `hw_aes_available`, which exists only to distrust 3.1's hook;
- `chacha20.rs:310` (avx512f), `:552` (avx2), `:778` and `:923` (neon);
- `poly1305.rs:686` (avx512ifma), `:1067` (avx2), and `stitch_ready` (`:130`);
- `sha512.rs:396` `x86_backend` (`avx2 && bmi1 && bmi2`, then `avx512vl`), **copied by hand** into the test at `sha512.rs:916,921`;
- `sha_hw.rs:24,29,72,98,102`. `sha1_supported` and `sha256_supported` are the same predicate "spelled out separately because the SHA-1 dispatch is a different call site" (`sha_hw.rs:96`);
- `keccak_x4.rs:24,47`.

**Already-visible disagreement:**

- On x86 there are two answers to "can GHASH use the carry-less multiplier":
  `clmul::supported()` says yes on a PCLMULQDQ-without-AES-NI CPU, but `Gcm`
  uses `wide_x86::tier()`, which requires AES-NI. That host gets software
  GHASH. Rare in practice, but it shows two owners.
- The AES backend is fixed at `Aes*::new` (`aes/mod.rs:399`), while
  `encrypt_blocks` and the CBC hooks re-probe `wide_x86::tier()` on *every
  call* (`aes/mod.rs:92,108,464,475`). `Gcm` caches its tier at construction.
  In tests, `test_cap::with` is thread-local and read per call. A `Gcm` built
  outside a cap but used inside one therefore runs a GHASH tier different from
  its AES tier. This is harmless today (both are verified), but the "which
  tier" answer is cached in some places and live in others.
- The `#[target_feature]` strings on the kernels (`wide_x86.rs:1267-1277`,
  `sha_hw.rs:155`, ...) form a third, textual copy of each predicate. Nothing
  ties them to the `cpu::` conjunctions.

**Owner.** Put it in `cpu.rs`: one `Caps` struct computed once, plus ZST tokens
(`AesClmul`, `WideAes(Tier)`, `Avx2`, `Avx512Ifma`, `ShaNi`, `ArmAes`, ...).
Each token's constructor is the single conjunction, and each kernel's safe
wrapper takes the token by value. Put the test masking (`TestProfile`,
`test_cap`) on that same struct. Today it is split between `cpu.rs` (env
profile) and `wide_x86::test_cap` (thread-local tier cap). The `wide_x86.rs:86`
comment admits the cap covers only AES and GHASH, and that the other backends
are reached by calling kernels directly. One owner gives a single "run this
test at every capability level" harness for all kernels.

### 2.2 "What key length does this AEAD take?"
**Sites:**

- `tls/crypto/suite.rs:28` `SuiteParams::key_len`, stored next to `aead`;
- `tls/conn/client12.rs:520-563`, six more `key_len` fields;
- `tls/crypto/aead.rs:61-84` `from_key`, which slices per `alg`;
- the cipher constructors (`Aes128::new(&[u8;16])`, ...);
- the test tables in `aead12.rs:519-521,543-544,724-726`.

`key_len` is a pure function of `AeadAlg`, and nothing checks that the stored
field agrees. **Owner:** `AeadAlg::KEY_LEN` (an associated const or a method)
in the cipher layer, with the `key_len` fields deleted.

### 2.3 "How many records may one key protect?"
**Sites:** `tls/crypto/aead.rs:88-92` (1.3: `1<<23` for all AEADs, a read-side
ceiling at `:94`), and `tls/crypto/aead12.rs:50-66` (1.2: GCM `23_726_566`,
ChaCha `u64::MAX`).

**They disagree.** ChaCha20-Poly1305 under TLS 1.3 is capped at 2^23. Under
TLS 1.2 it is effectively uncapped. GCM is 2^23 in 1.3 and 2^24.5 in 1.2. The
1.3 comment quotes "AES-CCM_8 ≈ 2²³" for a suite this crate does not
implement. Per-message caps live elsewhere again: `Gcm::MAX_PLAINTEXT_LEN` and
`ChaCha20Poly1305::MAX_PLAINTEXT_LEN`.

**Owner:** an `AeadAlg` descriptor in `cipher/` holding the confidentiality and
integrity limit and the per-message cap. The two crypters then apply one policy
(whether TLS 1.2, lacking KeyUpdate, uses the same number is a policy choice;
today it is an accident).

### 2.4 "HMAC-DRBG K/V update" (RFC 6979)
**Sites:**

- `rng/hmac_drbg.rs:112-149` (cached-key `rekey`/`update`);
- `ec/ecdsa.rs:43-81`;
- `ec/boxed.rs:177-213`;
- two test oracles in `hmac_drbg.rs:312-361` and `:479-511`.

The EC copies are correct, but each one decides independently how K/V are
initialised, updated and wiped, and they re-key `Hmac::new` per call (the
slow path `hmac_drbg.rs` was rewritten to avoid).

**Owner:** `HmacDrbg::new(int2octets(x), bits2octets(h), &[])`, then
`generate` (whose trailing `update(&[])` is exactly RFC 6979's retry step
"K = HMAC_K(V‖0x00); V = HMAC_K(V)"). Expose it as
`rng::rfc6979::<D>(x_oct, h_oct) -> impl Iterator<candidate T>`, and have both
EC callers do only `bits2int` and the range test.

### 2.5 "Which concrete digest does `HashAlg::X` mean?" and "Finished MAC"
`HashAlg` (in `tls/crypto/schedule.rs:83`) is a run-time enum over generic
`Digest`s. Every site that needs an HMAC re-matches it:

- `schedule.rs:186-187` (extract), `:432-435` (Finished);
- `tls/conn/server.rs:3522-3525` (Finished/binder);
- `tls/conn/client.rs:3732-3735`;
- the Sha256-only binder sites `server.rs:4986,5169` and `conn/mod.rs:10242,10311`.

Finished verification is then `bool::from(expected.ct_eq(body))` at six sites
(`server12.rs:1965,2020`, `client.rs:3369`, `client12.rs:2287`,
`server.rs:3093`, plus the binder compares at `server.rs:3766,3841`).

**Owner:** in the hash layer, `enum DynHash { Sha256, Sha384, ... }` with
`hmac`, `hkdf_extract` and `hkdf_expand` methods. In the schedule, one
`verify_finished(key, transcript, presented) -> Result<(), BadFinished>`. This
is off-scope (tls-crypto), but the missing piece is a run-time digest enum in
`hash/`, which is in scope.

### 2.6 "Is this verdict public?"
Three exits from `Choice`: `declassify()` (`ct/mod.rs:72`, documented as the
one place), `From<Choice> for bool` (`ct/mod.rs:99`, public and unmarked), and
`unwrap_u8()`. `ct/mod.rs:27-37` concedes that `declassify` and friends
"compile to nothing ... review aids". A grep shows `bool::from` on secrets in
production at `rsa/emsa.rs:154,627`, `ec/ed25519.rs:413,427,453`,
`ec/ecdsa.rs:310`, `tls/conn/*` (above), `tls/crypto/aead.rs:470`, and others.

**Owner:** `ct`. Make `declassify` the *only* exit in non-test code: drop
`From<Choice> for bool` or gate it to `cfg(test)`, and make `unwrap_u8`
`pub(crate)` for the limb-mask helpers only. A `brokkr.toml` text rule like the
one already guarding `asm!` (`barrier.rs:11`) would hold the line.

### 2.7 "Constant-time mask from a byte comparison"
`ct::ord` / `ct::eq` exist, but `kdf/pbes2.rs:718-747` (`ct_le_u8`,
`ct_nonzero_u8`, `ct_in_range_1_to_16`) and `rsa/emsa.rs:90` (`ct_lt_u8`)
rebuild their own masks and call `ct::barrier::mask_from_bit` directly.
`ct/barrier.rs` claims to be the one barrier, and it is, but mask construction
has three owners. **Owner:** `ct` should export byte-mask helpers
(`Choice::to_mask_u8`, `u8::ct_le`), and PKCS#7 unpadding should be one
`ct::pkcs7_unpad` (see 3.4).

### 2.8 "Counter block after n GCM blocks"
`gcm.rs:51` `inc32`; `gcm.rs:378-379` recomputes `ctr0 + fused/16` mod 2^32
inline; the x86 kernels compute it via `Lanes::add32`; the aarch64 kernel does
it in `clmul.rs`. A `GcmCounter(u128)` with `advance(n)` would make the tail
formula impossible to get wrong separately.

### 2.9 "Is a Merkle-Damgård state right after its pad block?"
The HMAC fast-path guards (`msg_len == 64 && block_len == 0`, and for the
short path `msg_len == 64 + block_len`) are written three times:
`hash/block.rs:115,153`, `hash/sha256.rs:160,185`, and the SHA-512 equivalent
at `sha512.rs:179-220` with 128. These guard a fast path whose wrong answer is
a wrong MAC. The decision should live once, in the shared buffer type (3.3).

### 2.10 "What PBES2 salt and iteration count are acceptable?"
`encrypt` requires `salt_len >= 8` and `iterations != 0` (`pbes2.rs:237-250`).
`decrypt` accepts any non-empty salt and checks iterations against
`Pbes2Limits` (`pbes2.rs:112-138`, `parse_kdf_algid`). The asymmetry is
documented, but it is two policies for one question. `Pbes2Limits` should carry
`min_salt_len` and be applied by both directions.

### 2.11 "What does an AEAD do on a failed open in a stitched path?"
`gcm.rs:534-545` and `chacha20poly1305.rs:206-221` each re-encrypt the
decrypted prefix independently, each with its own doc caveat. GCM's doc admits
that unauthenticated plaintext exists in the buffer between the passes and is
never restored if a panic unwinds in between (`gcm.rs:493-499`). A shared
"decrypt-then-verify with restore" guard (a drop guard that re-applies the
keystream unless disarmed on success) would put the contract in one place and
make it unwind-safe.

---

## 3. Structure

### 3.1 Replace `BlockCipher` + hooks with concrete AES modes **[struct, big]**
`cipher/mod.rs:16-104` defines a public generic `BlockCipher` with:

- `encrypt_blocks` / `decrypt_blocks`, whose defaults are overridden by AES;
- `#[doc(hidden)] hw_aes_schedule` (returns raw round keys);
- `#[doc(hidden)] cbc_encrypt_hook` / `cbc_decrypt_hook`.

Only `Aes128` and `Aes256` implement it (plus the `Liar` test in
`gcm.rs:783`). The hooks exist so `Gcm<C>` and `Cbc<C>` can reach AES-specific
kernels through a generic. Because the hook is "public and overridable", GCM
treats its answer as untrusted (`gcm.rs:56-80,314-323`) and re-checks the CPU
and the schedule. The trait also publicly exports an AES key-schedule
accessor.

**Target shape:**

- `enum AesKey { K128(Schedule128), K256(Schedule256) }` plus a `Backend`
  captured once, holding the capability token (2.1) instead of `AesBackend` +
  per-call `tier()`.
- `Gcm` and `Cbc` concrete over `AesKey`. Monomorphise internally on NR.
- The fused path takes `(&Schedule<NR>, WideAes)` directly. `fused_schedule_ok`,
  `hw_aes_available`, the three hooks and the `Liar` test all disappear.
- If a generic block-cipher trait is wanted for third parties, keep it minimal
  (`encrypt_block` only) with a separate, slow, generic `GcmGeneric<C>`. Today
  nothing needs one.

This mirrors `ed029df`: one record layer, with the state carried by type
instead of by flags.

### 3.2 `wide_x86.rs` lives under `aes/` but owns GHASH and GCM
`aes/wide_x86.rs` (1595 LOC) contains the x86 GHASH table (`HTable`,
`ghash_table`, `hash_blocks`), the stitched GCM kernel and its test cap. GCM's
x86 GHASH lives under AES, while its aarch64 GHASH and stitched loop live in
`cipher/clmul.rs`, and `clmul.rs` on x86 supplies only `gf_mul`. GHASH, the
same algorithm, is split across three files by architecture accident.

**Target layout:**

```
cipher/aes/{soft, x86, arm}
cipher/ghash/{soft, clmul_x86, pmull_arm}   (one GHASH trait/enum, one HTable type per arch)
cipher/gcm/{mod, fused_x86, fused_arm}
```

Dispatch is by the token from 2.1. The `Lanes` abstraction is good and should
stay; it just should not be inside `aes/`.

### 3.3 Three Merkle-Damgård buffers (four counting straumr-proxy)
- `hash/block.rs` `MdState<W>`, whose doc says it is for "MD4 / MD5 / SHA-1 /
  RIPEMD-160", but only SHA-1 uses it in this crate.
- `hash/sha256.rs:93-236` `State256`, a field-for-field re-implementation of
  `MdState<8>` with big-endian length.
- `hash/sha512.rs`, the same with 128-byte blocks and a 128-bit length.
- `straumr-proxy/src/md.rs:7` `Engine`, which carries MD4 and MD5 itself
  because `MdState` is private.

**Target:** one `MdBuffer<const B: usize, S: Compress>` (block size, length
width and endianness as associated consts of the compression type). It owns
update, finalize, the HMAC fast-path guards (2.9), `zeroize`, and the
bulk-compress entry. Then move MD4 and MD5 into `hash/legacy/` behind a
feature, or export `MdBuffer` so the proxy stops carrying a copy. The
`block.rs` function-pointer fields (`compress: fn`, `compress_blocks:
Option<fn>`, `len_be: bool`) are run-time state for compile-time facts, and an
indirect call per block on SHA-1.

### 3.4 `kdf/pbes2.rs` belongs with the key containers
It depends on `der`, `cipher`, `hash`, `kdf::pbkdf2` and `rng`. It is consumed
by `x509/privkey.rs`, `rsa/boxed.rs` and `ec/boxed.rs`. It is a format module:
`x509/pkcs8/encrypted.rs` (or a top-level `pkcs8/`). Problems along the way:

- **[hazard]** `decrypt`/`decrypt_with_limits`/`decrypt_pem` return the private
  key as a plain `Vec<u8>` (`pbes2.rs:303,314,411`). `x509/privkey.rs:194`
  re-wraps it in `Zeroizing`, but direct public users get no wipe. Return
  `Zeroizing<Vec<u8>>`.
- **[hazard]** On the CBC path, `buf` holds the plaintext. The padding check
  wipes it on failure (`pbes2.rs:704`), which is good, but on success
  `truncate` leaves the padding bytes in capacity. That is harmless, but if
  the return becomes `Zeroizing` it is covered anyway.
- `integer_to_u32_or` (`pbes2.rs:567`) is a private DER INTEGER decoder. The
  DER module should own "non-negative minimal INTEGER to u32".
- PKCS#7 unpadding with private constant-time helpers (2.7).
- `kdf/` would then be HKDF and PBKDF2, which is what the name says.

### 3.5 `zeroize.rs` depends on `bignum` and `ct`
`zeroize.rs:118` implements `DefaultIsZeroes for crate::bignum::Uint<LIMBS>`
(with an `unsafe` byte wipe justified by `Uint`'s layout), and `:134` for
`ct::Choice`. A support primitive that must know the layout of an asymmetric
type is an edge pointing the wrong way. Move those impls into
`bignum/uint.rs` and `ct/mod.rs`. The coherence rules allow it, since the
trait is local.

### 3.6 Secret containers: four owners
These exist side by side:

- `zeroize::Zeroizing<T>`;
- `tls::secret::Secret32` (`tls/secret.rs:34`);
- `tls/crypto/schedule.rs::Secret`;
- dozens of hand-placed `Zeroize::zeroize(&mut k)` calls on stack arrays
  (`pbes2.rs:286,369,387`, `tls/crypto/aead.rs:67,74,81`, and in hmac, hkdf,
  hmac_drbg, chacha20poly1305);
- two more private `wipe` helpers: `tls/crypto/aead.rs:318` and
  `tls/conn/mod.rs:107`;
- per-kernel vector `wipe`s, which are justified because vector types cannot
  implement `Zeroize`.

Hand-placed wipes are exactly what an early `?` skips. `pbes2.rs:348-350`
explicitly re-orders code to avoid that. **Target:** key material in this
scope is born inside `Zeroizing<[u8; N]>` (or a `SecretKey<N>`), and
`Aes*::new`, `ChaCha20::new` and `Hmac::new` take it. The hand wipes go away.

### 3.7 Test-only production surface
`CtOption` and all its methods (`ct/mod.rs:183-300`), `ct_ne`,
`conditional_swap`, `HmacDrbg::reseed` (a bug, see 0.5), `AesRounds`,
`compress512_soft` and `clmul::supported` (x86) are all `#[cfg(test)]` items in
non-test modules. Some are probably for wycheproof or other tests, but they
make the shipped API look different from the tested one. Either ship them
(`reseed` must ship) or move them into `#[cfg(test)] mod` blocks next to their
users.

### 3.8 Stale or wrong doc claims (code-level)
- `cipher/mod.rs:172-173` names `ChaCha20::apply_keystream_djb` and
  `Salsa20::apply_keystream`. `Salsa20` does not exist in the crate.
- `cipher/mod.rs:30,143` and `AeadError` mention AES-CCM and GCM-SIV. Neither
  exists, and `try_seal`/`try_open` do not exist either.
- `hash/block.rs:1-8` claims an MD4/MD5/RIPEMD family that this crate does not
  have.
- `hash/sha256.rs:90` says "shared by SHA-256 (they differ only in ...)", left
  over from a removed SHA-224.
- `sha256.rs:241` cites XMSS keygen profiling, but there is no XMSS here.
- `hmac_drbg.rs:233` references `kdf::kbkdf` / `HmacPrf`, which do not exist.
- `tls/crypto/aead.rs:88-91` justifies 2^23 by AES-CCM_8.

Per the house rule, reword these to what the code does rather than updating
the claims.

### 3.9 Test layout
- Every accelerated kernel has its own ad hoc "differential vs scalar" test
  with its own xorshift generator (`gcm.rs:603`, `sha512.rs:925`,
  `hmac_drbg.rs:515`, ...) and its own `report_kernel` gate. With capability
  tokens (2.1), a single `for caps in cpu::test_levels()` harness could run
  every primitive's KAT suite at every level. That is what `wide_x86::test_cap`
  does for AES/GHASH only, and its own comment (`wide_x86.rs:86-90`) says the
  other kernels are tested by calling them directly instead.
- `HmacDrbg` has two reference oracles (`matches_textbook_transcription` and
  `matches_rekeying_reference`) testing the same property.

---

## 4. Other findings (bugs, performance, surprises)

- **[perf] Sandy Bridge, the declared target, gets scalar code for everything
  except AES and GHASH.** ChaCha20 kernels need AVX2 or AVX-512. Poly1305
  needs AVX2 or IFMA. SHA-512 needs AVX2+BMI1+BMI2. SHA-256 and SHA-1 need
  SHA-NI. Keccak needs AVX2. `cpu.rs` probes `avx` and `sse41` but does not
  export them. An SSSE3/AVX 4-way ChaCha20 (the classic `vpshufb`-rotate
  kernel), an SSE/AVX SHA-256 and SHA-512 message-schedule kernel (the Intel
  "AVX1" SHA-2 paths), and a 2^26-radix Poly1305 on SSE2/AVX would make
  ChaCha20-Poly1305 and SHA-2 competitive on the machine this project
  promises to run on. The `cpu_seals` measurement (`cipher/mod.rs:190`) under
  `STRAUMR_TEST_CPU=sandybridge` would show the gap.
- **[perf]** `[T]::ct_eq` (`ct/eq.rs:73`) builds a `Choice` per element, and
  each `Choice::from` goes through `barrier::opaque`. A 48-byte HMAC tag
  compare is therefore 48 barriers and 48 byte-wise and-folds. OR-accumulating
  `a ^ b` over `u64` words and running one barrier at the end is the standard
  shape and is no less constant-time.
- **[perf]** `MdState` dispatches compression through function pointers on
  every block (SHA-1 only). Minor, but it disappears with 3.3.
- **[hazard]** `ct::select_limbs_into` and `assign_limbs` (`ct/select.rs:75,85`)
  silently operate on "the common length" of their slices. A length mismatch
  becomes a partial select instead of a panic. Add
  `debug_assert_eq!`s (or `assert!`s, since lengths are public).
- **[hazard]** On the fused GCM decrypt, an unwinding panic between the
  decrypt and the restore leaves unauthenticated plaintext in the caller's
  buffer (`gcm.rs:493-499` documents this). A drop guard (2.11) fixes it.
- **[surprise]** `HmacDrbg::rekey` (`hmac_drbg.rs:117-135`) has an
  "`provided.len() > 3`" slow branch guarded by a `debug_assert!(provided.len()
  <= 3)`. With `reseed` test-only, the only callers pass at most 3 parts, so
  the slow branch is dead in release and asserted-against in debug. Pick one.
- **[surprise]** `hkdf_extract` special-cases an empty salt as `HashLen` zeros
  (`hkdf.rs:27-31`). HMAC already zero-pads a short key, so the branch gives
  the same result as `Hmac::mac(&[], ikm)`. Harmless, but it is a second
  answer to "what is the empty-salt key".
- **[surprise]** `cpu.rs` `TestProfile::SandyBridge` masks `avx2`, `sha`,
  `bmi1` and `bmi2`, but leaves `fma` and `f16c` set. Real Sandy Bridge lacks
  both. Nothing consumes them except the `avx512f` chain, which `avx2=false`
  already kills, so this is cosmetic. Still, the profile should mirror the
  `build_stays_within_sandy_bridge` list (`cpu.rs:56-65`), which *does* include
  `fma`. That is two lists answering "what does Sandy Bridge lack".
- **[surprise]** The TLS 1.2 suite-order rationale (`client12.rs:516-519`) calls
  ChaCha20 "the no-AES-NI fallback", but the order is static and never
  consults `cpu::aes()`. Given the scalar-only ChaCha on Sandy Bridge, AES-GCM
  first is correct there. On a CPU without AES-NI, though, the stack still
  prefers software AES-GCM, which is far slower than scalar ChaCha. Preference
  could come from the same capability owner (2.1).

---

## 5. Suggested order of work

1. Ship `HmacDrbg::reseed` (0.5) and align the record limits (2.3). Both are
   small and fix behaviour.
2. Add capability tokens in `cpu.rs` and a forge-proof `Tier` (2.1, 1.3). This
   unlocks 3.1 and 3.9.
3. Make the AES modes concrete with a typed schedule, and add the GHASH
   typestate (3.1, 1.1, 1.4). Then do the `ghash/` and `gcm/` re-layout (3.2).
4. Unify the MD buffer (3.3) and add a run-time `DynHash` for the TLS layer
   (2.5).
5. Make `HmacDrbg` the RFC 6979 engine (2.4).
6. Move PBES2 out of `kdf/` (3.4), and add the `ct` byte-mask and
   `pkcs7_unpad` helpers (2.7).
7. Enforce `declassify` as the only `Choice` exit (2.6).
8. Build the Sandy Bridge vector kernels (section 4) on top of the token
   harness.
