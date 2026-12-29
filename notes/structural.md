# Structural findings from the design hunt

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

Shape and placement: facts that should be types, and moves, splits and rewrites.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## STR-001 - Whole blocks should be a type down to the kernels

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

The fact "this is a whole number of blocks" is established, thrown away and established again:

| Path | What happens |
|---|---|
| `AesKey::encrypt_blocks(&mut [[u8; 16]])` | `aes::crypt_blocks` flattens it to `&mut [u8]`. `soft`, `x86` and `arm` each rebuild it with `as_chunks` |
| `Ghash::blocks(&[[u8; 16]])` | Flattened for x86, not for Arm (BUG-001). `ghash_kernel` asserts a multiple of 16 |
| `Gcm::fused_bulk` | Masks with `!15` on x86 and `!127` on Arm. The kernels assert 16 and 128 |
| `Compress::blocks(&[[u8; B]])` | `compress_blocks`, `compress256_blocks` and `compress512_blocks` flatten. `x86_backend(data.len() / 128)` divides to recover the count |
| `poly1305::imp::State::{blocks2, blocks4}(&[u8])` | Assert multiples of 32 and 64, after the caller masked with `!31` and `!63` |

What a kernel does with a ragged buffer is therefore decided per kernel, and the answers differ:

- **Panics:** x86 GCM and GHASH, fused Arm GCM, SHA-512 AVX2 and AVX-512, Poly1305 stripes.
- **Silently ignores the tail:** all AES batch kernels, Arm GHASH, every SHA-1 and SHA-256 kernel,
  SHA-512 on AVX, on Arm and in portable code.

Silently skipping a tail is the bad one for a cipher or a hash. The Poly1305 vector kernels
(`&[[u8; 128]]`) and `stitched_loop` (`&mut [[u8; PASS_BYTES]]`) show the right form: a ragged buffer
cannot be expressed, there is nothing to assert, and nothing can unwind.

Do: every kernel entry takes `&[[u8; B]]`, or groups of them. Split with `as_chunks_mut` at the one place
that has bytes. The asserts, the masks, the `encrypt_blocks needs whole blocks` tests and
`ctr_ghash_fused_rejects_ragged_buffer` go. This also strengthens the `Rollback` argument, which
depends on no kernel panicking after its first store.

## STR-002 - The direction of a cipher should stay a type

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`cipher::aead::{Direction, Seal, Open}` is a type for sealing and opening. At the kernels it turns into
booleans whose meanings are opposite:

- `stitched_loop(.., open: bool)` gets `D::OPEN`.
- `fused_x86::gcm_crypt(.., encrypt: bool)` and `fused_arm::ctr_ghash_fused(.., encrypt: bool)` get
  `!D::OPEN`.
- `gcm_kernel` has `const ENC: bool`, `aes::crypt_block` has `const DEC: bool`, `soft::crypt_blocks` has
  `const INV: bool`, and `sub_layer` takes `inv: bool`.
- `fused_x86::slot(lanes, encrypt)` and `GcmBlocks::observe(true, ..)` add two more.

A swap here hashes plaintext instead of ciphertext. The differential tests would find it, but the type
is already there. Pass `D: Direction` as the type parameter down to the kernels. For AES use
`Forward` and `Inverse` markers, which are another fact than seal and open (GCM opens with the
forward cipher).

The same goes for `add_block(h, m, full: bool)` in `poly1305/imp.rs`, which takes apart the `Block` type
that `poly1305.rs` made for this.

## STR-003 - Tags and other secret outputs

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**`AeadTag` derives `PartialEq` and `Eq`.** It is a public type with a public array in it, so
`expected == received` compiles and is variable time. `Zeroizing` leaves equality out on purpose and
says so. `MacTag` has none either. Remove the derive and implement `ConstantTimeEq`, and let tests
compare `.0`.

**`MacTag` is not wiped.** It holds `D::Output` bare. Whether it is a public tag or a derived key is left
to whoever remembers `into_secret()`. `Hmac::verify` wraps the computed tag before comparing, while
`MacTag::verify` leaves it. In TLS, `Secret::hmac` calls `into_bytes()` and rewraps a plain array,
although `into_secret()` exists.

**Digest output is the same question one level down.** `Digest::Output` is `[u8; N]` with a doc comment
asking callers to wrap secret ones.

Do: hold `Zeroizing<D::Output>` inside `MacTag`, so that secret is the default and `into_public()` is the
marked way out. That also removes the choice between two `verify` functions. For `Digest`, add
`digest_secret` and `finalize_secret`, which write into guarded storage.

## STR-004 - Nonces and sequence numbers: one sealer that counts

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Nonce96` says that whoever makes one guarantees at most one message under its key. The type is `Copy`,
its field is public, and `seal` and `open` take the same type. Nothing distinguishes a nonce that was
counted, drawn or read from the wire.

The counting is done above, twice:

- `RecordCrypter::{peek_nonce, next_nonce}` in `crates/straumr-tls/src/tls/crypto/aead.rs` XORs the
  sequence number into the IV.
- `RecordCrypter12::aead_nonce` in `aead12.rs` has the same XOR in its ChaCha20 arm, and
  `salt || seq` for GCM.

Both carry `aead`, IV, `seq` and a limit from `limits::write_records_per_key`. That limit depends only
on the `AeadAlgorithm` (and the record size), so it is a fact about the cipher that lives in TLS.

Do: `straumr-crypto` offers `Sealer` and `Opener`, each made from an `AeadKey`, a `NonceScheme` (`Xor` or
`SaltAndCounter`) and a message limit. `Sealer` owns the counter and has no method that takes a nonce.
`Opener` advances only on success, as TLS 1.3 needs. For one-shot use, `AeadKey::seal_once(self, ..)`
consumes the key, which is what PBES2 does in effect. `Aead::seal` with a caller's nonce can then become
private or `#[doc(hidden)]`. The reserved last slot for an alert in TLS 1.2 stays a policy of TLS, through
a `remaining()` query.

A smaller step, if that is too much at once: split `SealNonce` (not `Copy`, consumed) from `OpenNonce`.

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`RecordCrypter` (`crypto/aead.rs`) and `RecordCrypter12` (`crypto/aead12.rs`) each have the XOR nonce, the bound on writes and reads, the length check, the removal of plaintext after a failed seal, and the rule for the counter. The last one differs: a failed seal uses up its number in TLS 1.3 and not in TLS 1.2. Neither is unsafe as written, since nothing was emitted. But it is the most delicate rule in the layer, and it should have one answer.

Owner: one `Sealer { aead, nonce scheme, seq, bound }`, with `NonceScheme` as it is in `aead12.rs`. The versions keep their framing and additional data.

## STR-005 - The ChaCha20 counter

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

GCM has `Initial`, `GcmCounter`, `Mask` and `LengthBlock`, so its counters cannot be mixed up. ChaCha20
passes `counter: u32` everywhere: `block`, `apply_keystream`, `try_apply_keystream`, `keystream16` and
five kernels, which also return `(usize, u32)` for "bytes done" and "next counter". Block 0 is the
Poly1305 key, and only the constants `KEY_BLOCK` and `PAYLOAD` keep it apart from the payload.
`apply_keystream(nonce, 0, buf)` compiles and gives that key away.

The nonce loses its type too: `Nonce96` becomes `&[u8; Nonce96::LEN]` in every ChaCha20 signature and
`&[u8; 12]` in the kernels.

Do: a `BlockCounter` whose only public start is the payload, with `one_time_key(nonce)` as the one user of
block 0. Kernels return the untouched tail and the next counter, which is what `Progress` already is.

## STR-006 - Keccak's rate and domain

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`Keccak::new(rate: usize)` and `finalize(pad: u8)` take the two halves of one parameter set at different
times. `0x06` is written twice in `sha3.rs`, SHAKE's `0x1F` is a constant, and 136 serves both SHA3-256
and SHAKE256. `KeccakXn::new(kernel, msgs, pad: u8)` is a second copy of the pairing, and it checks its
const parameter `RATE` with a run-time `assert!`.

Do: sealed marker types such as `Sha3_256Params` with `RATE` and `DOMAIN`, used by `Keccak<P>`,
`KeccakXn<K, L, P>` and `Digest`. The rate check becomes a `const` assertion. An unfinished sponge and a
squeezing one become two types, which removes `squeeze_offset` from the first and the flag `fresh`
from the batch.

## STR-007 - A keyed HMAC state

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`MdBuffer::hmac_iterate` and `hmac_short` must know that a state has absorbed exactly one pad block. They
infer it from arithmetic: `msg_len == B + block_len`. That tells how many bytes went in, not that they
were a pad. `Engine::iterate` returns a `bool` for "I did it", and `short` returns an `Option`, because
the caller cannot know in advance.

`PreparedHmac` is by construction in that state, yet it stores a whole `Hmac`, that is two complete
hashers with empty buffers.

Do: `PreparedHmac<D>` holds `D::Keyed`, for Merkle-Damgård digests the two chaining values and for the
sponges the two states. `iterate_xor` is then total and needs no fallback path or check. `Hmac` is
`Keyed` plus a stream. The precondition is in the type, a clone copies 64 or 128 bytes instead of two
whole hashers, and `Engine`, `Streaming`, `Blocks` and `block_mac!` go.

## STR-008 - The traits and errors of randomness

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Two traits that are always written together.** Nearly every function that draws secrets says
`R: RngCore + CryptoRng`, dozens of times across straumr-crypto, straumr-tls, straumr-server and
straumr-test-tls. `CryptoRng` is not a subtrait of `RngCore`, so a bound can forget it, and
`rsa/keygen.rs` does: `window_start(rng: &mut impl RngCore, ..)` draws prime candidates. Make it
`CryptoRng: RngCore`, so that the short spelling is the safe one.

**`EntropySource` is a third trait for the same thing.** `ConfigRng` in
`crates/straumr-tls/src/tls/connection/mod.rs` implements all three by hand, though
`&dyn EntropySource` already is an `RngCore + CryptoRng`. If the drawing functions took
`&dyn EntropySource`, or `impl EntropySource + ?Sized`, only the generators with mutable state would
need the other traits, and the engines could drop their type parameter `R`.

**`RngError` mixes three domains.** `Os`, `System` and `Unavailable` are about a source. `EmptyEntropy`
and `ReseedRequired` are about a DRBG. `RetryLimitExceeded` is about a caller whose source returned
unusable values. `OsRng` can give only the first group, but its type says otherwise. A caller that
would retry the first, reseed for the second and give up on the third has to know which is which. Split
into `SourceError` and `DrbgError`, with `KeygenError::Exhausted` where sampling happens.

**`TrustedSeed`** is described as an assertion by the caller, but is a struct with public fields, as easy
to write as `DrbgInput`. Give it a constructor whose name says what is promised.

## STR-009 - PBKDF2's iteration count

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`keys::pbes2` validates a `NonZeroU32`, calls `pbkdf2(.., count.get(), ..)`, and `pbkdf2` makes a
`NonZeroU32` again and can return `Error::ZeroIterations`. PBES2 therefore carries an
`Error::Kdf(Pbkdf2Error)` whose causes cannot occur: the count is nonzero, and the output is a fixed
32 bytes. Take `NonZeroU32`, add `pbkdf2_array::<N>` in the manner of `Prk::expand_array`, and both
errors go.

`Salt` is a type, while `password`, `ikm` and `info` are `&[u8]`. `Password` exists, but in
`keys::pbes2`. It belongs in `kdf`.

## STR-010 - Thresholds without a unit or a sense

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`tuning.rs` is a good owner, but all of its values are `usize`:

- `CHACHA_AVX512`, `CHACHA_AVX2`, `CHACHA_XMM` and `CHACHA_NEON` are the largest input left to scalar
  code, compared with `>`.
- `POLY_IFMA`, `POLY_AVX2`, `stripes::FOUR` and `stripes::TWO` are the smallest input for a kernel,
  compared with `>=`.
- `SHA512_AVX2_BLOCKS`, `CBC_BLOCKS` and `GCTR_BLOCKS` are in blocks.

Someone tuning these will get one wrong by one unit or one byte. Two newtypes suffice, `MinBytes` and
`MinBlocks`, each with `admits(len)`, and one sense throughout.

## STR-011 - CPU levels by name

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`cpu/levels.rs` generates `Level::SANDYBRIDGE` and the other constants, and `Coverage::expect` takes
them. But `with_level`, `named` and the probe's `at_level` take `&str` and panic on a typo, so
`named("sandybridge")`, `named("haswell")`, `with_level("portable", ..)` and the lists in
`aes/mod.rs`, `gcm/mod.rs` and the TLS probe are spelled by hand. Pass `Level`. For the probe, export the
constants. Only the environment variable needs parsing.

`Features(u32::MAX)` stands for "no cap" in `HOST`, in the thread's `CAP` and in four comparisons. It is
a sentinel beside real sets, and `Coverage::expect` compares a level's name with `HOST.name` to deal with
it. An `enum Cap { None, To(Level) }` says it.

## STR-012 - Untie AES from GCM

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`aes::Backend::Hardware { isa, plan: gcm::Plan }` puts GCM's choice of tier into every AES key. So:

- `aes/mod.rs` imports `gcm::Plan`, and `gcm/mod.rs` imports `aes::AesKey`.
- `aes::selected_plan` answers `aes_gcm_accelerated`, and `gcm::Plan::kernels` names the AES kernel.
- `Ghash::new` asks the AES key which carry-less multiplier to use.
- A CBC key for PBES2 probes for AVX-512 and VAES, and stores a GCM tier that it never uses.

The comment on `Plan` gives the reason: the choice must hold "even when the key is later wrapped under a
different test capability mask". That can happen only in `gcm_keeps_key_tier`. Production code took its
shape from a test of the test harness.

Target:

```text
cipher/
  aead.rs            Aead, AeadKey, AeadAlgorithm, Sealer, Opener
  open_guard.rs      Direction, Progress, Rollback (now below the tests of aead.rs)
  aes/               key schedules and the block permutation, no knowledge of modes
  gcm/
    engine.rs        enum Engine { TwoPass { aes, ghash }, Fused { tier, table } }, chosen once
    fused/{x86,arm}.rs
    ghash/
  cbc.rs             with padding, see D5
  chacha20/  poly1305/  chacha20poly1305.rs
```

`Gcm::new(key)` chooses the engine. `seal` and `open` match on it once, so `fused_bulk`, `seal_fused` and
`open_fused` need not return an `Option` for "no such engine", and the double `tag_mask` goes.
`Plan`, `Tier` in `Ghash` and `selected_plan` become one enum.

## STR-013 - Move the observation of kernels out of the kernels

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Over 40% of `cipher/gcm/fused_x86.rs` is not the kernel: `Completions`, the thread-locals, `slot`,
`completed`, `GcmBlocks`, `gcm_at_every_level` and four tests that stand at the top level instead of in
`mod tests`. `completed` runs inside the kernel, between the last store and the arming of the rollback,
and needs a comment that it must not panic.

Put them in `gcm/observe.rs`. Better, count in `entry!`, which already reports entries through
`levels::entered` in tests. If an entry also reported the length it was given, `GcmBlocks` could be a
general `KernelRuns` for every primitive, and the kernels would contain no test code.

## STR-014 - One layout for kernels

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`hash/` grew by accretion:

- SHA-256: portable and SSSE3/AVX in `sha256.rs`, SHA-NI and Arm in `sha_hw.rs`.
- SHA-1: portable in `sha1.rs`, both hardware kernels in `sha_hw.rs`.
- SHA-512: portable, AVX, AVX2 and AVX-512 in `sha512.rs` (over a thousand lines), Arm in
  `sha512_arm.rs`.
- Keccak: the sponge in `keccak.rs`, two kernels and a second sponge in `keccak_batch.rs`, the schedule
  in `batches.rs`.

In `cipher/`, names say little about the content: `simd.rs` is AVX2, `simd512.rs` is AVX-512F, `xmm.rs` is
two builds, `imp.rs` is radix 2^44, and the documentation of each kernel is on its `mod` line in the
parent, away from the code.

Use one rule, a directory for each primitive and a file for each kernel, named after its token:

```text
hash/sha256/{mod,portable,x86_ssse3_avx,x86_sha_ni,arm_sha2}.rs
hash/sha512/{mod,portable,x86_avx,x86_avx2_avx512,arm,arm_model}.rs
hash/sha1/{mod,portable,x86_sha_ni,arm_sha2}.rs
hash/keccak/{mod,sponge,batch,portable,x86_avx2,x86_avx512f}.rs
hash/{digest,registry,merkle_damgard,hmac}.rs
```

`mod.rs` of each has the dispatcher and nothing else. Kernel documentation moves into the kernel. This also
gives CON-007 its directory rule. `hash/mod.rs` today holds the traits, the registry macros, the label report
and the sealing, which `digest.rs` and `registry.rs` would separate.

## STR-015 - `zeroize.rs` is three modules

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

It has the wiping traits, the containers for exported keys (`SecretBytes`, `SecretPem`) and
`SharedSecret`, whose comment says "Here because both `ec::x25519` and `mlkem` return it". Make a
`secret/` module: `wipe.rs` (`Zeroize`, `Zeroizing`), `export.rs` and `agreement.rs`, with the macro of CON-004.

`SharedSecret` also has `DerefMut` to `[u8]`, while its neighbours are read-only so that nothing changes a
secret in place. Remove it unless a caller turns up that needs it.

## STR-016 - Dependency edges of the symmetric code that point up

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

- **`hash` depends on `der`.** `HashId::oid` returns `der::Oid`, so digests need the DER module.
  Object identifiers are how others name an algorithm. Put `HashId -> Oid` into `algorithm_oid.rs`,
  which already depends on `der`.
- **`poly1305` depends on `chacha20poly1305`** for `OneTimeKey`, and the AEAD depends on `poly1305`. The key
  type belongs to the authenticator that consumes it. The AEAD is then its only maker by visibility.
- **`cipher` returns errors from several files.** `InvalidLength`, `TagMismatch` and `CounterOverflow` in
  `cipher/mod.rs` each have one producer. Move them there.

## STR-017 - Test sources and keys of straumr-crypto are shared by path

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`#[path = "../../straumr-crypto/src/fixture_drbg.rs"]` compiles this file again in `crates/straumr-tls`
(`tests/pki.rs`, `tests/support/party.rs`), twice in `devtools/bench` and in `devtools/fuzz`.
`test_util.rs`, which includes it, is compiled into the unit tests of straumr-tls. Each inclusion makes
another type. To make that work, `lib.rs` has `extern crate self as straumr_crypto`.

It also declares `impl CryptoRng for FixtureDrbg<Sha256>`, a deterministic generator marked as secure,
inside the `src` directory of the published crate. It is included only under `cfg(test)`, so it does not
reach users as API, but its source ships in the package.

Make an unpublished crate `straumr-test-crypto` that depends on straumr-crypto, for all users outside it.
The crate's own unit tests cannot use it, since they would see a second straumr-crypto. They keep a small
private version, or `straumr-test-support` gets the generator over its own xorshift.

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`crates/straumr-crypto/src/fixture_drbg.rs` is included by path in `pq.rs`, `devtools/bench` twice,
`straumr-tls/tests` twice, and in the crypto tests. In the fuzzer it belongs to `pq.rs`, and
`tls_peers.rs` and `tls_wire.rs` fetch it from there as `crate::pq::fixture_drbg`, which is an owner by
accident. A `straumr-test-crypto` crate can hold it for all but the unit tests of `straumr-crypto` itself,
which would otherwise see two copies of the crate. The PEM files reached by `include_str!` across crates
could move there too; `straumr-test-support::pem` has some of them already.

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`crypto/signature.rs` and `fixtures.rs` both include `crates/straumr-crypto/src/fixture_drbg.rs` with `#[path = "../../../../crates/..."]`, and `fixtures.rs` includes test keys from that
crate's `testdata`. A source file of a published crate is thus compiled into two foreign modules, outside its own API. It should be in `straumr-test-support`.

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

**Sources of another crate** are compiled into tests by path: `straumr-crypto/src/test_util.rs` in `lib.rs`, and
`straumr-crypto/src/fixture_drbg.rs` in `support/party.rs` and `pki.rs`. They belong in a test-support crate.

*Hunter `test-kit`; paths relative to `crates/`.*

The RSA test keys have two owners, `test_support::pem::RSA_2048` and `rsa_test_key_a()` in
`straumr-crypto/src/test_util.rs`, a file that `straumr-tls` compiles a second time by path.

## STR-018 - Tests of the symmetric code

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

- **`gcm/mod.rs` is about 40% code.** Known answers, differential tests and x86 tier tests are in one
  module of nearly 700 lines, with `cfg` on imports. Move them to `gcm/tests/{vectors,engines}.rs`.
- **Each `expect` chain repeats full paths** such as `crate::cpu::levels::Level::WESTMERE`, and most suites
  end with `let _ = ran;` for other architectures. If `Coverage` took a table of
  `(Level, Kernel)` rows that is empty where there are no kernels, both would go.
- **Which kernels have to be covered is listed by hand in each suite.** A new kernel without an `expect` is not
  noticed. With kernel identities declared by `entry!` (CON-001), one test could compare "all declared" with
  "all expected". Entries without an `@ID` exist already: the three in `pmull_arm.rs`.
- **`cfg(test)` API on production types:** `Gcm::{j0, encrypt_with_variable_nonce,
  decrypt_with_variable_nonce, validate_nonce}`, `AesRounds` and the hardware `aes_round` entries. The
  last two test one round that nothing else uses. The key schedules and FIPS vectors cover the
  permutation, so I would delete them. If something needs a single round, I did not find it.

## STR-019 - ML-DSA does not use the Keccak batches

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`hash::batches::plan` and `KeccakXn` run four or eight SHAKE streams at once. Only `mlkem/sampling.rs` uses
them. `mldsa/sample.rs` absorbs and squeezes one stream at a time in `matrix`, `noise` and `masks`.

ML-DSA expands k x l matrix entries, 30 for ML-DSA-65 and 56 for ML-DSA-87, at two sites
(`mldsa/mod.rs` and `mldsa/sign.rs`). Each is a one-block input, the case that `KeccakXn` handles.
`gen_matrix_batched` in ML-KEM is close to what is needed. This helps only CPUs with AVX2 or more and does
nothing for Sandy Bridge.

The API should improve first: `Batch::Eight` and `Batch::Four` make each caller match on the CPU and call
`first_chunk_mut::<LANES8>()`. A `shake128_each(inputs, |stream, block| ..)` would hide the widths, and the
`x86_64` conditions in `sampling.rs` with them.

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`hash::batches::plan` and `KeccakXn` run four or eight SHAKE streams at once. `mlkem/sampling.rs` uses
them. `mldsa/sample.rs` does not, and its three samplers have the shape they were built for:

- `matrix`: k·l independent SHAKE128 streams over 34 bytes, 56 of them for ML-DSA-87. They run for key
  preparation and again **for every verification**.
- `noise`: k+l independent SHAKE256 streams over 66 bytes.
- `masks`: l independent SHAKE256 streams over 66 bytes, for every signing attempt.

All inputs fit the single-block absorb that `KeccakXn` requires, and squeezing block by block is what it
offers. This touches no formula. The scalar path remains for the baseline CPU, which has neither AVX2
nor AVX-512, so the gain is on newer machines only. The module header of `keccak_batch.rs` ("for
ML-KEM") and the `keccak_x4` description in `lib.rs` would need the wider wording.

A related point: `PublicKey` keeps no matrix, while `PrivateKey` keeps it. A CA or trust-anchor key that
verifies often expands it each time. An optional prepared form would be the counterpart to
`Prepared`.

## STR-020 - Portable GHASH is slow

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`ghash/soft.rs` does 128 steps with two masks per step, so 256 passes through the barrier for each 16-byte
block. That is what makes AES-GCM so slow without PCLMULQDQ or PMULL. The TLS default order avoids it,
but a peer that offers only AES-GCM, or a PBES2 file, does not. BearSSL's `ghash_ctmul64` is constant time
through integer multiplication with holes, and BearSSL is already among the credited sources in
`LICENSES/`. It needs a constant-time 64-bit multiply, which the portable Poly1305 already assumes. The
bitwise version would remain as the oracle.

## STR-021 - Two GHASH representations on x86

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`clmul_x86.rs` works in the POLYVAL form, `gf_mul_x86.rs` in the older shifted form, and `Engine::Clmul`
stores `h` beside the table for the second. The header of `gf_mul_x86.rs` names the benchmark that would
decide whether it can go. A one-block call of `ghash_chunk::<Xmm>` with the last table entry would do. That
benchmark is worth running: a file, a kernel, an entry point and a stored secret depend on it.

## STR-022 - `Uint<L>` is a plain residue, a Montgomery residue, a scalar and a modulus

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`ec/p256.rs` and `ec/p256_field.rs` both define `type Fe = Uint<4>`. In `p256.rs` that alias is used
for:

- Montgomery coordinates (`Point`, `Jacobian`),
- plain coordinates (the arguments of `lift_affine`, the result of `to_affine`),
- scalars (`mul_generator(&Fe)`, `scalar_mul(&Fe, ..)`, `invert_scalar(&Fe)`),
- the order (`ORDER: Fe`).

`ec/weierstrass.rs` does the same with `Uint<L>`: `mul` is modulo p in Montgomery form, `mul_mod_n`
is modulo n on plain residues, and `add_mod` takes the modulus as a third argument of the same type.

The sharpest case is `CurveArith` in `ec/ecdsa.rs`:

```rust
fn double_mul_x_eq_vartime(&self, u: &Uint<L>, v: &Uint<L>, x: &Uint<L>, y: &Uint<L>, r: &Uint<L>) -> bool;
```

These are two scalars, two coordinates and a scalar, all interchangeable to the compiler. `product`
and `inverse` in the same trait are modulo n and do not say so in their type.

The outer layer is already right: `Scalar`, `SecretScalar`, `Affine`, `Product` and `Signature` in
`ec/values.rs` are good types. They unwrap to bare `Uint` at the trait, where most of the
arithmetic is.

The crate has three better precedents:

- `mlkem/poly.rs`: `Polynomial<Form>` with `Coefficients`, `Transform` and `ScaledProduct`. The
  missing factor of R is part of the type.
- `mldsa/poly.rs`: `Poly`, `Ntt` and `Acc`. "Only a sum of Montgomery products can be inverted" is
  enforced by the types.
- `bignum/boxed_montgomery.rs`: `Montgomery` is distinct from `BoxedUint` and is checked at run time
  against its context.

Proposal: `FieldElement<C>` (always Montgomery, fields private), `PlainCoordinate<C>` and
`Scalar<C>`, with `CurveArith` stated in those. `MontModulus<L>` should likewise return a residue
type and not a `Uint`.

## STR-023 - `BoxedUint` is both the public modulus and the private exponent

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`bignum::BoxedUint` is the one public integer type. It is used for `n` and `e`, and also for `d`,
`p`, `q`, `dP`, `qInv` and the blinder. The following consequences are held off only by prose:

- `BoxedUint::to_be_bytes` returns an unguarded `Vec<u8>`. `RsaPrivateKey::private_exponent` has to
  warn that it "would copy it into an ordinary buffer".
- `==` and `bit_len` take variable time. The type's documentation tells the caller to use `ct_eq` for
  secrets. `public_bit_len` exists beside `bit_len` because the type cannot say which one is allowed.
- `declassify(&mut self)` changes what a value is without changing its type.
- `PrivateComponents { n, e, d, factors }` and `SuppliedCrt { dp, dq, qinv, .. }` (`rsa/key.rs`) are
  public structs of same-typed fields. Named fields help, but nothing stops `d` from being passed on
  as `n`.
- `Debug` hides the modulus because it cannot know that it is public.

Proposal: `PublicInt` and `SecretInt` over one private limb buffer. `SecretInt` has no `==`, no
`bit_len`, and writes to `SecretBytes` only. `declassify` becomes `SecretInt -> PublicInt`.
`SecretExponent` and `PublicExponent` in `bignum/mod.rs`, which are wrappers put on at the call,
then become unnecessary. The invariant they state would hold from the moment a number is read.

`RsaModulus` (odd, inside a policy) and `RsaExponent` (odd, at least 3, below n) should replace the
loose pair in `RsaPublicKey`. `CheckedPublicParts` is that idea already, but it is private and is
taken apart at once.

## STR-024 - The secret inputs of the raw `BoxedMontModulus` operations are untyped

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`Montgomery` values carry an `Arc<()>` identity, and a value from another modulus panics. The plain
operands do not. `mul_mod`, `sub_residues` and `mul_plain` take any `&BoxedUint` with "for `a, b < n`"
in the documentation. In `rsa/private_op/crt.rs` residues modulo `p`, `q`, `rᵢ` and `n` go through
the same functions with the same type, and passing `m_q` to `mont_p.sub_residues` without the
`mont_p.reduce` compiles. The result check would catch it, at the price of the slow path on each
signature.

`limbs_at(n)` also **truncates** a wider value silently. The reduction is by convention.

Proposal: a `Residue` that holds the same identity as `Montgomery` and is made only by `reduce`.

## STR-025 - Lazy and reduced limbs of Curve25519 have one type

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

In `ec/curve25519/field.rs`, `add_lazy` and `sub_lazy` return `Fe`, and "it must not be fed to another
lazy op" is a sentence in the documentation. The bound is a property of the value, so it should be
`Lazy(Fe)`, accepted by `mul`, `sq` and `mul_small` and by nothing else. Breaking the rule gives
wrong field arithmetic only for some inputs, the kind of error that random tests miss.

`point.rs` already lives close to the edge: `add_niels` feeds sums of multiplier outputs and `2·Z`
through a second lazy operation (`zz2.add_lazy(&tt)`), which the comment there justifies by its own
bound. That contradicts the rule on `add_lazy` as written ("both inputs must have limbs `< 2^52`"),
since `zz2` can have limbs up to `2^52 + 2^14`. The arithmetic is fine (the results stay below the
`2^54` that `mul` accepts), but two places state different contracts. Types with two bounds would
settle it. The IFMA backend has a third bound (`F4` limbs below `2^52`), with `carry` turning a bare
`[__m256i; 5]` into an `F4`. That is the right pattern.

## STR-026 - Table entries are arrays with a layout in a comment

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`P256_GEN_TABLE` entries are `[u64; 8]` read as `x‖y`, and are picked apart limb by limb in
`scalar_mul`, `mul_generator`, `jac_add_naf_digit` and `gather_affine`. `ED25519_BASE_TABLE` entries
are `[u64; 15]`, split separately in `Niels::from_entry` and in `ifma.rs::niels_cached`. The P-384
table is typed (`ROWS: [[Affine; 32]; ..]` in `ec/weierstrass/p384.rs`), so a static table of structs
is known to work here. Do the same for the other two.

## STR-027 - A `bool` that means failure

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`mldsa/sample.rs::challenge` and `from_bytes` return `true` when sampling **failed**. Callers read
`if sample::challenge(..) { return Err(..) }`. A `bool` from a function of that name reads as success.
Return `Result<(), Exhausted>`.

## STR-028 - RSA sizes, salt lengths and `RsaPolicy`

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- RSA modulus bits are `usize` in `RsaPolicy` and `rsa::Error::ModulusBits`, and `u32` in
  `SignaturePolicy::min_rsa_bits` and `MAX_RSA_BITS`. `tls:signature_registry/mod.rs` converts in
  `rsa_sizes` (`unwrap_or(u32::MAX)`), `admits_size` and a const assertion.
- PSS salt lengths are `u32` in `keys::PssParams` and `usize` in `rsa::PssSalt`. They are converted in
  `DigestPss::parameters` (`expect`), `tls:signature_registry/rsa.rs::verify_pss` (a failure becomes
  `Verification`) and `rsa_fits` (a failure becomes `false`). That is three answers to a case that
  cannot arise on the supported targets.
- `RsaPrivateKey::try_generate(bits: usize, ..)` accepts any number and refuses at run time.

Proposal: `ModulusBits(u32)` and `SaltLen(u32)`, owned by `rsa`.

`RsaPolicy` also carries four limits, of which a given operation uses one to four.
`RsaPolicy::GENERATION` has to document that two of its fields "say nothing of a generated key", and
`Error::ModulusBits` hands all four to somebody who asked for a size. Split it into a size range and
the parser's work limits.

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- `RsaPolicy.min_bits`/`max_bits` are `usize`, `SignaturePolicy.min_rsa_bits` is a public `u32`, `MAX_RSA_BITS` a
  `u32`, with conversions and `unwrap_or(u32::MAX)` in `rsa_sizes`.
- One struct is used as structural bounds (`DEFAULT`, `LEGACY`), as a strength policy (`POLICY` in `jose.rs`,
  `LOG_KEYS` in `sct.rs`) and as the range of the generator (`GENERATION`, whose doc has to say that half its
  fields mean nothing there). `LEGACY` is marked **Insecure** and is what every correct caller in `straumr-tls`
  has to use.
- An empty range is a legal value, and a test in `plan.rs` builds one through the public field.

Proposal: `ModulusBits` as a type, a private constant for what the parsers can process at all (256 to 16384 bits,
exponent, primes), and `RsaStrength(RangeInclusive<ModulusBits>)` for whoever judges. `AnyPublicKey::from_spki_der`
then has no policy argument, and each `*_with_policy` twin disappears. This is a change of default for direct
users of `straumr-crypto`, who get 512-bit keys parsed. The key should then be hard to use without naming a
strength, at the least in `verify`.

## STR-029 - An ML-DSA signature has a type, and verification does not take it

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`mldsa::Signature` binds a parameter set to checked framing. `PublicKey::verify` takes `&[u8]`, so:

- `Signature::parse` has no caller outside tests.
- The hints are parsed and thrown away by `parse`, and parsed again by `verify_mu`.
- Checking a signature of one set under a key of another is found out only through the length.

ECDSA has the right shape: `EcdsaSignature::from_der(der, curve)` and then `verify(msg, &sig)`. Give
`mldsa::Signature` its unpacked parts (commitment, `z`, hints), let `verify` take it, and keep
`verify_bytes` for convenience if it is wanted. RSA has no signature type at all, only `&[u8]` and
`Vec<u8>`.

## STR-030 - The three shared secrets are three types

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

| Agreement | Returns |
|---|---|
| `X25519PrivateKey::diffie_hellman` | `SharedSecret<X25519PublicKey, 32>` |
| ML-KEM `decapsulate` | `SharedSecret<MlKem768EncapsKey, 32>` |
| `EcdhPrivateKey::diffie_hellman` | `Zeroizing<Vec<u8>>` |

TLS then wraps the last one itself (`P384Secret` in `tls:tls/crypto/kex/ecdhe.rs`), to stop the hybrid
from mixing its two halves up. The curve is known only at run time in `EcdhPrivateKey`. A
`SharedSecret` that is tagged with its `CurveId`, or a typed `EcdhPrivateKey<P384>` for callers that
know, would give TLS what it builds by hand. `SharedSecret` also implements `DerefMut`, which I see a
use for only in tests.

## STR-031 - Outcomes of the public-key code that a caller cannot branch on

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- **`rsa::Error::InvalidKey`** covers at least nine causes: `d` out of range, a factor too small or
  too wide, bit lengths that cannot add up, an even factor, equal factors, a wrong product, a `d`
  that does not invert `e`, factors with a common divisor, a supplied CRT value that is wrong, and a
  public key in the envelope that is not this key's. `derive_crt` even turns a typed error into
  `None` with `.ok()?` so that `assemble` can say `InvalidKey` again. ML-DSA gets this right with
  `InvalidKey { set, form, fault }`. An operator with a broken key file learns only "the components
  of the RSA key do not fit together".
- **One enum per family for every operation.** `ec::Error` has 13 variants. `verify` can return
  `Verification` alone and `diffie_hellman` can return `CurveMismatch` alone, but callers see all 13.
  TLS answers with `.map_err(|_| ..)` and a comment explaining why the others cannot occur
  (`ecdhe.rs::agree`). `lib.rs` says that "each operation says which of its errors it can give",
  which means in prose. `EcdsaPrivateKey::sign` returning `RngError` alone shows the better way.
  Proposal per family: a key-reading error, a signing error and a verification error.
- **`EcdsaSignature::from_der`** reports a component out of range as `Error::Verification`, though
  nothing was verified. A caller cannot tell a malformed signature from a wrong one, which it can
  with ML-DSA (`MalformedSignature`).
- **`EcPublicKey::from_sec1`** gives `Malformed` for a wrong length and for a wrong tag alike. TLS
  needs the difference and so repeats the framing (CON-015).

## STR-032 - Move key containers out of the arithmetic

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`keys` imports `ec`, `rsa` and `mldsa`, as a registry must. In the other direction:

- `ec/key.rs`, `ec/x25519.rs`, `rsa/codec.rs` and `mldsa/encoding.rs` import `keys::Codec`,
  `keys::pkcs8` and the macro `pkcs8_writers!`.
- `ec::Error` and `rsa::Error` have `Decryption(keys::pbes2::Error)`. So the error of a scalar
  multiplication can say that a password was wrong.
- `rsa/pss.rs::DigestPss::parameters` returns `keys::PssParams`, and `keys/pss.rs::for_hash` calls
  `rsa::DigestPss`. That is a cycle over one fact.

Because no layer owns the container, the surface is uneven:

| | PKCS#8 | encrypted PKCS#8, read | SPKI writer | SPKI reader |
|---|---|---|---|---|
| RSA | `rsa/codec.rs` | yes, with and without policy | `keys/public.rs` | `keys/public.rs` |
| EC | `ec/key.rs` | yes | `ec/key.rs` | `keys/public.rs` |
| X25519 | `ec/x25519.rs` | no | `keys/public.rs` | `keys/public.rs` |
| ML-DSA | `mldsa/encoding.rs` | no | `mldsa/encoding.rs` | `mldsa/encoding.rs` |

Proposal: an algorithm module knows only the formats that are its own (SEC 1 `ECPrivateKey` and
points, PKCS#1, the raw FIPS encodings). `keys` owns PKCS#8, SPKI, PBES2 and PEM for all of them,
through one internal trait (algorithm identifier, inner private encoding, public encodings). Typed
access is then `PrivateKeyReadOptions::read::<EcdsaPrivateKey>()` or a `TryFrom<AnyPrivateKey>`.
`PssParams` belongs to `rsa`, and its DER to `keys`.

What it buys: CON-010 and CON-011 disappear, the per-type `from_pkcs8_*` families with and without policy and
password go, and `ec::Error` and `rsa::Error` lose their container variants. A new algorithm gets every
container by implementing one trait.

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`rsa/codec.rs`, `ec/key.rs`, `ec/x25519.rs` and `mldsa/encoding.rs` each read and write PKCS#8 by calling back
into `keys::pkcs8`, `keys::pbes2` and `keys::Codec`, while `keys::private` and `keys::public` call into
them. The cost is visible:

- `rsa::Error` and `ec::Error` have `Decryption(pbes2::Error)` and `UnexpectedAlgorithm`, so a
  *signature verification* has a type that includes "wrong password". `x509::Error` embeds those, and
  `tls/pki/rule.rs` has to map and test `Rsa.Decryption` as a certificate fault.
- The size of the API is a product: `RsaPrivateKey` has ten `from_*` functions (PKCS#1/PKCS#8 x DER/PEM x
  default/policy, plus two encrypted). None honours `byte_limits`, `Pbes2Limits` or
  `authenticated`. Only `PrivateKeyReadOptions` does.
- The four readers say the same thing in four ways. "The public key in the envelope is not its own" is
  `rsa::Error::InvalidKey`, `ec::Error::PublicKeyMismatch`, `X25519Error::PublicKeyMismatch` and
  `mldsa::Error::InvalidKey { form: PrivateEnvelope, fault: Inconsistent }`. `envelope_tests.rs` has a
  translation table (`Kind::encoding`, `unexpected`, `not_its_own`) just to assert that they agree. For RSA the
  caller cannot tell a foreign public key from broken factors.

Proposal: the algorithm modules take components (`RsaPrivateKey::from_crt_components`,
`EcdsaPrivateKey::from_bytes`, `PrivateKey::from_seed` exist). `keys/` owns PKCS#1, SEC 1, PKCS#8, SPKI and
PBES2, with one `KeyImportError { container, fault }`. One reader, `PrivateKeyReadOptions`, with
`read_pem`/`read_der`, and typed access by `LoadedPrivateKey::into_rsa()` or `expected`. Remove the per-type
`from_pkcs8_*` family. `rsa::Error` keeps only what RSA can do wrong.

Four parallel enums then collapse as well: `Codec`, `PrivateCodec`, `PrivateKeyKind` and the variants of
`AnyPrivateKey`. The mapping from a key to its kind is written inline in `PrivateKeyReadOptions::finish`, and
again as strings in `Debug`. `AnyPrivateKey::kind()` should own it. `finish` also checks `expected` only
after the whole import, so a damaged RSA key where ECDSA was asked for is reported as a bad RSA key.
The kind is known from the OID.

`RsaPrivateKey` and `EcdsaPrivateKey` have `from_pkcs8_der_encrypted`, X25519 and ML-DSA do not
(`keys/envelope_tests.rs` has a `continue` for them).

## STR-033 - `ec` holds two implementations of prime curves, split by history

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`ec/p256*.rs` and `ec/weierstrass*` do the same job. The complete formulas of Renes, Costello and
Batina are transcribed twice (`point_add`, `add_mixed` and `double` in `p256.rs`, `add_complete` and
`double` in `weierstrass.rs`). More important is what each side lacks:

| | P-256 | P-384 | P-521 |
|---|---|---|---|
| Inversion modulo p and n | safegcd | Fermat | Fermat |
| Variable-base ladder | Jacobian, signed digits, affine table | projective, unsigned digits | same as P-384 |
| Fixed base | comb | comb | **the general ladder** |
| Verification | Jacobian, stored odd multiples of G | projective, odd multiples of G made anew each time | same as P-384 |
| Final comparison | with an inversion | without | without |
| Dedicated squaring | yes | no | no |

**safegcd for the wide curves is written and tested and not used.** `SafegcdModulus<LIMBS, S>` takes up
to nine limbs, its module documentation names the round counts for 384 and 521 bits, and
`matches_fermat_384_and_521` covers both fields and both orders. Production instantiates it for 256
bits alone (`p256.rs`, `p256_field.rs`, `curve25519/field.rs`). `weierstrass.rs::invert_mont` and
`invert_mod_n` still do about 384 or 521 squarings and a multiplication for every four bits. A
signature does two such inversions and a verification does one. This is small, separate and safe to do
before the rewrite.

Proposal:

```
ec/
  point.rs          SEC 1 framing, affine points
  scalar.rs         Scalar, SecretScalar, sampling
  weierstrass/
    field.rs        trait Field: mul, square, add, sub, invert; the generic Montgomery one
    formulas.rs     complete projective and Jacobian, once, over Field
    ladder.rs       variable base, fixed base over a table type, double-scalar for verification
    p256/           field and table
    p384/           table
    p521/           table, to be added
  ecdsa.rs
  ecdh.rs
  montgomery/       x25519.rs and the present curve25519/
```

The present generic engine stays valuable as the test oracle that it already is. The exceptional-case
argument on `P256::jac_madd` is written for general `B` and `n`, but has to be done again for each
order.

Smaller faults of the same area, which the layout above settles:

- P-256 lies at the root of `ec` and P-384 below `weierstrass`.
- Imports go in circles: `values` with `ecdsa` (for `CurveArith`), `curves` with `weierstrass` (via
  `P384Params`).
- `ecdsa.rs` contains `ecdh` and the backend trait.
- P-256 points are read through the generic engine, whatever `P256` could do itself.
- `P256` is a struct that carries the constant `b` and is constructed for each operation, where the
  other engines are zero-sized statics.
- `P256Work`, a bench instrument, sits in the production file and is exported through `ec`.

**P-521 key generation and signing** use the general ladder for the base point (this entry). No TLS group
uses P-521, so this matters for certificate signing alone.

## STR-034 - `ec/key.rs` does four jobs

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

It has the key types, the ECDSA and ECDH operations, the DER of signatures, and SEC 1 with PKCS#8 and
PEM. RSA (`key.rs`, `codec.rs`) and ML-DSA (`mod.rs`, `encoding.rs`) separate these. `ec/x25519.rs`
mixes the function, the keys, the errors and PKCS#8 as well. After STR-032 each should be: the key, its
operations, its own format.

## STR-035 - The uniform sampler lives in the prime search

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`bignum/prime.rs` owns `draw`, `uniform_below`, `DRAW_LIMIT` and `DrawError`. The users are Miller-Rabin
and EC key generation (`ec/values.rs`). `rsa/work.rs` begins by explaining that these limits are
elsewhere. Rejection sampling is randomness and not primality: move it to `rng/sample.rs`, where
`RngError::RetryLimitExceeded` already is (see CON-022).

`rsa/work.rs` collects constants of two unrelated subjects, the prime search and the blinding cache.
Each belongs beside the code that it limits.

## STR-036 - `bignum` is a public module for one type

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`bignum` is public so that RSA users can name `BoxedUint` and `WidthError`. With STR-023 the two integer
types belong to `rsa` as its vocabulary, and `bignum` becomes private. Its opening comment, which tells
users that most of the module is not for them, goes with it.

Inside, `Uint` and `BoxedUint` are two integer types with separately written `reduce`, `shr_bits`,
`bit_len`, comparisons and byte codecs. Limb slices could carry both. That is code and not a
decision, so it is a low priority.

## STR-037 - ML-KEM and ML-DSA have no common shape

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

ML-KEM uses const generics, stack arrays and one type per set. ML-DSA uses a run-time enum, `Vec`s and
one type for all sets. Either can be defended, and I would not unify the arithmetic. The vocabulary is
another matter: both export `ParameterSet`, `KeyForm` and `ImportFault`, with different meanings. The
names of the types follow four styles (`EcPublicKey`, `RsaPublicKey`, `X25519PublicKey`,
`mldsa::PublicKey`, `MlKem768EncapsKey`). In a crate whose modules are all public, pick one.

`mlkem::ParameterSet` has no `ALL`, no lengths and no use beyond the text of an error.

## STR-038 - Tests of the public-key code mirror an earlier design

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- `rsa/tests/encoding.rs` and `rsa/tests/key_encoding.rs` both test PKCS#1 parsing. Five tests have
  the same name in both: `from_pkcs1_der_rejects_nonzero_version`, `.._even_exponent`,
  `.._mismatched_modulus`, `.._equal_primes` and `.._private_exponent_out_of_range`. This looks like
  the remains of two key types. Merge them.
- RSA tests are attached at three levels: `encoding_tests` and `pkcs1` from `rsa/mod.rs`, and five more
  files as children of `tests/key.rs`. `tests/pkcs1.rs` wraps its content in a further `mod tests`.
- `ec/ecdsa.rs` has RFC 6979 tests for P-256 through the public key types, and so has
  `ec/key/tests.rs`.
- `ec/mod.rs` mounts `tests/ecdh.rs` as a module called `ecdh`, a name that the production function
  should have.
- `mlkem/tests/interop.rs::openssl_interop_768_unchanged_after_refactor` is named after an event.
- `rsa/emsa.rs` tests raise the private field `k` by 8 to reach a path. That builds a key that no
  constructor can make. A modulus with a bit length of 1 modulo 8 reaches the shorter encoding
  honestly.

The vocabulary for the Wycheproof suites is good: undecided `acceptable` cases fail, unused vector
files fail, and the policy sits with the family. One gap: there are no Wycheproof suites for ML-DSA in
`wycheproof/pq.rs`. ML-DSA has its own corpus in `mldsa/vectors.rs`, so this may be intended. I did not
check what the upstream set offers.

## STR-039 - Miller-Rabin leaves the Montgomery domain, and builds more than it uses

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

**Miller-Rabin leaves the Montgomery domain and enters it again** in each round
(`bignum/prime.rs`: `pow`, then `to_mont`). A power that returns `Montgomery` saves two
multiplications for each round, and the comparison with 1 and `n − 1` could be done in the domain. The
gain is tiny beside the exponentiation.

**Attribution of work.** `BoxedMontModulus::new` builds the IFMA form of every modulus on capable
CPUs, including one for each Miller-Rabin candidate. Those do use it, for the ladder but not for the
squarings after it, which are portable.

## STR-040 - `EcdsaSignature::halves` gives public numbers as secret bytes

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

**`EcdsaSignature::halves`** returns public numbers as `SecretBytes`. It is harmless, and blurs what
that type says.

## STR-041 - `HashId` has no comparison in constants

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

**`HashId` has no const equality**, so `tls:signature_registry/scheme.rs` compares
`curve.natural_hash() as u8 != hash as u8`. A `const fn same(self, other)` on `HashId` says it
better.

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`HashId` has no `const` comparison, so `scheme.rs` compares `as u8`. Give it one.

## STR-042 - Give signature algorithms a home in `straumr-crypto`

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

**What is there.** One concept has these representations:

| Type | Where | What it adds |
|---|---|---|
| `Operation` | `signature_registry/algorithm.rs` | the real algebra |
| `Kind` | same | `Operation`, or ECDSA with the curve open |
| `AlgorithmId` | same | 27 flat names, bijective with `Kind` |
| `SignatureAlgId` | `x509/signer.rs` | the same algebra again, for issuing |
| `SignatureAlgorithmIdentifier`, `SignatureParams`, `KeptAlgorithm` | `x509/sigalg.rs` | as read from a certificate |
| `CertSigner` | `x509/signer.rs` | algorithm and key, for issuing |
| `SigningKey` | `tls/identity.rs` | key, for handshakes |
| `SigningKeyRef` | `keys/private.rs` | key that can sign |
| `Family` | `signature_registry/scheme.rs` | kind of scheme |
| `SigKind` | `tls/crypto/suite.rs` | kind of key for TLS 1.2 suites |
| `Ps256` | `jose.rs` | one row, for tokens |

The verifier for an algorithm exists once (`AlgorithmId::verify`). Its counterpart, the signer, exists
three times: `SigningKey::sign`/`sign_rsa`, `CertSigner::sign_with_rng` and `Ps256Signer`. Each picks the
digest, calls `with_digest!`, and maps entropy failures out of `rsa::Error` and `mldsa::Error` for
itself.

**Edges that point the wrong way.** `signature_registry` sits at the crate root as if it were below
`x509` and `tls`. In fact:

- it returns `x509::Error`, reads `x509::limits`, and takes `x509::SignatureAlgorithmIdentifier`;
- it re-exports `tls::codec::SignatureScheme` and uses `tls::ProtocolVersion`;
- `x509` uses it for OIDs, policy and verification, and `x509::signed` also reads
  `tls::pki::limits`;
- `tls` uses both.

So `x509` cannot be understood, tested or published without TLS, and `jose` cannot use the registry at all.

**Proposal.** A module `straumr_crypto::signature`:

```rust
/// How a signature is made. Knows nothing of certificates, schemes or policies.
pub enum SignatureAlgorithm {
    Pkcs1(Pkcs1Hash),           // SHA-1 is a variant here and nowhere else
    Pss(PssParams),             // mask and exact salt included
    PssShake(Shake),
    Ecdsa(HashId),              // the curve is the key's
    MlDsa(ParameterSet),
}

impl SignatureAlgorithm {
    fn read(id: &AlgorithmIdentifier<'_>) -> Result<Self, ReadError>;  // unknown OID is a variant of its own
    fn write(&self) -> Encoded;
    /// The only place that says whether this key makes such signatures.
    fn with_key<'k>(self, key: &'k AnyPublicKey) -> Result<Fitting<'k>, KeyMismatch>;
}

pub enum KeyMismatch { Kind, Curve, ParameterSet, PssOnly, Restriction, NoRoom }

impl Fitting<'_> { fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), VerifyError>; }
impl SigningKeyRef<'_> { fn sign(&self, algorithm: SignatureAlgorithm, ...) -> Result<Vec<u8>, SignError>; }
```

`Fitting` has no other constructor, so there is no verification of a pair that has not been matched, and
`InternalFault::SchemeWithoutVerifier` in `tls/crypto/sign.rs::verify_signature` stops being possible.

What stays in `straumr-tls`:

- `tls::schemes`: `scheme()`, `SCHEMES`, `find_by_tls_scheme`, `tls12_names`, and the `rsae`/`pss` form,
  which is a TLS notion about how the key is certified.
- `SignaturePolicy`, `Use`, the configuration names. It judges a `Fitting`, not an id and a key that
  were matched elsewhere.

`SignatureAlgId` and `CertSigner::algorithm` disappear into `SignatureAlgorithm`. `jose` becomes a table
from JWS names to `SignatureAlgorithm` with a floor, and ES256 or RS256 is a row and not a module.

The PSS parameters also stop getting lost. Today `resolve` turns an identifier with parameters into an
`AlgorithmId` without them, and `verify` pairs the id with `algorithm.params()` again. `SignatureParams::None`
under a PSS entry silently means "the TLS profile". A policy cannot see the mask or the salt: permitting
`rsa-pss-pss-sha256` permits MGF1 with SHA-384 and an empty salt on certificates. That may be the right
policy, but the type should let it be a decision.

## STR-043 - `ident.rs` holds two different things

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`ReferenceName`, `DnsName` and their parsing are a public vocabulary that `straumr-proxy` (`pac/wpad.rs`) and
`straumr-http` use as well. The rest (`strip_trailing_dot`, `looks_like_ip_literal`, `has_empty_dns_label`,
`is_plain_host`, `ComparableHost`) are predicates for names found *in certificates*. They are together because
both are about DNS. The second group belongs in `x509`, as the constructor of a type (STR-048).
`pki/identity.rs::PresentedDns` is a third piece of that type, in a third module.

## STR-044 - Files and tests of keys and the signature registry

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- `signature_registry/mod.rs` has the module's docs, `find_by_oid`, room in a modulus, three policy methods on
  `SignaturePolicy`, then `mod policy` inline with the rest of `SignaturePolicy`, then 600 lines of
  tests. The policy is one type with its implementation in two places. It should be a file.
- The tests in `signature_registry/rsa.rs` build PSS SPKIs and parameters by hand (`pss_spki_der`, `pss_params`).
  `x509/sigalg.rs`, `keys/pss.rs`, `keys/public.rs`, `keys/envelope_tests.rs` and `tls/shown.rs` have builders of
  their own for the same bytes. That is only repetition, but it repeats because reading of one structure is
  tested through four layers. With STR-042 the parameter grammar is tested once, in `keys/pss.rs`.
- `der/mod.rs` is reader, tags, errors, integer helpers and elements in one. `pem` is under `der` and shares
  only `Error::Pem`, which is there so that `?` works. PEM is a container around any bytes and would do better
  as a sibling with its own error. Then `der::Error` no longer says "invalid DER" for a missing block.
- `SignaturePolicy` keeps a sorted `Vec<(Operation, Use)>` over a closed set of 24 operations and two uses. A
  `u64` of bits (or two) would make it `Copy`, usable in `const`, and equality, `without_curve`,
  `has_public_chains` and `permits_curve` one mask each. `has_public_chains` now builds a whole `modern()` and two
  `Vec`s to compare. The indices can come from `AlgorithmId::ALL`.

## STR-045 - The verdict of a policy on a pair

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`check_chain_signature` returns `Ok(())` for "permitted" and also for "the policy has a use for both, but they do not
go together, so ask the verifier". `x509/signed.rs` keeps the meaning alive in prose: once the policy has passed,
`UnsupportedAlgorithm` from the verifier "means that the signature is not by this key". The same variant means
"unknown algorithm" everywhere else. A third outcome (`Ok(Permitted)`, `Err(Mismatch)`, `Err(Refused(..))`) removes the
convention, and with it the reason for `Unverified`'s long comment. `fits` and `with_key` give it for nothing.

## STR-046 - Message and signature are neighbours of one type

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`message` and `signature` are adjacent `&[u8]` in every verifier: `AlgorithmId::verify`,
`signature_registry::verify`, `rsa::verify_*`, `Ps256Verifier::verify`, `mldsa::PublicKey::verify`. Swapping them
compiles and fails closed. `EcdsaSignature` shows the better shape. A borrowed `Signature<'a>(&'a [u8])` is enough.

## STR-047 - What a buffer of DER is

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`encode_sequence(content)`, `encode_context`, `SecretWriter::concat`, `pkcs8::encode(algorithm, private_key)`,
`TbsInput` (seven slices) and `check_tbs_for_signing(tbs, sig_algid)` take `&[u8]` that is sometimes the contents of an
element, sometimes one whole element, sometimes a run of them. `Vec<u8>` comes back in each case. The reader has
`DerElement` for a whole element, and the writer does not return it. So `Parameters::element` parses what the previous
line encoded, with `expect` in `keys/pss.rs`, three times in `keys/pbes2/wire.rs`, twice in `keys/identifier.rs` and in
`x509/signer.rs`, and in `pbes2::encrypt` with a `?` that makes "the encoder is broken" an `Error::Der` of the envelope.

- An owned `Element` (public and secret form) that the encoders return. `sequence([&Element])` takes elements.
  `Parameters::Element` takes one without a check, and the seven `expect`s go.
- `pkcs8::encode(algorithm: &[u8], private_key: &[u8])` can be called the wrong way round, which would put a secret in
  the algorithm field. With `Element` and a secret type it cannot.
- Tags are `u8`. `encode_tlv(0x1f, ..)` writes a header that the reader here rejects, and `encode_string(tag, s)`
  and `encode_unsigned(tag, n)` accept any tag. `ShortTag` exists for context numbers only. A `Tag` type with
  universal constants closes this, and `Error::UnexpectedTag` can print names instead of hex.
- `Codec::fixed()` has an `unreachable!` and `check_fixed` returns `Malformed` for codecs with variable parameters.
  Split the enum into fixed and variable codecs and neither exists.

## STR-048 - Host names from certificates, and name constraints

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`dns_san_name` checks an entry and returns `&str`. It is carried as `Vec<&str>`, `Vec<String>` and
`GeneralName::Dns(String)`. The doc of `strip_trailing_dot` says "every DNS comparison in this module normalizes it
away first", and tells of the constraint that was escaped when one did not. That is now kept by hand in
`pki/identity.rs`, in `pki/name_constraints.rs` (four times), in `x509/name_constraints.rs` (three times) and in the
predicates themselves.

`PresentedDnsName<'a>` should be what `dns_san_name` returns: no trailing dot, not address-like, no empty label,
wildcard known (`Exact | Wildcard { suffix }`), and comparisons that ignore case as its only comparisons. The encoded
form stays available for whoever needs the bytes. `ComparableHost` is nearly that for URIs, but its field is
`pub(crate)`, so the check in `parse` can be stepped around. Mailboxes travel as `(&str, &str)` and need the same.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `Issue::dns_names: &[&str]` and the same argument of six constructors also take IP addresses and wildcards.
  `CertificationRequest::create` too. They are host patterns.
- `GeneralName::{Dns, Email, Uri}(String)` are plain strings. `subject_alt_name` checks the encoded result, so a bad
  value lives until then, and a space or `*.*.com` as a DNS name is signed.
- Whether a name is a wildcard is worked out from the text in `names_from_strings` (`starts_with("*.")`, `&host[2..]`)
  and again in `PresentedDns::wildcard_suffix` (`tls/pki/identity.rs`), which the excluded-subtree check also uses.
- There are two vocabularies for one constraint: `Subtree` (strings, for writing) and `DnsSubtree`, `EmailSubtree`,
  `HostSubtree`, `IpSubtree` (typed, for reading). The writer converts to the reading types only to see whether the
  result is `Invalid`.

Proposed: `CertifiedHost { Exact(DnsName), Wildcard(DnsName), Ip(CertifiedIp) }` in `ident.rs`, where `CertifiedIp`
cannot be mapped, used by issuance and matching alike. For constraints, one set of subtree types with `TryFrom<&str>`
that cannot be invalid, and on the reading side `Base<T> { Known(T), Unintelligible }`. The rule "unintelligible permits
nothing and excludes everything" is then written once, and today's `Invalid` arms and the mapped network of BUG-011 fall
under it.

## STR-049 - Smaller axes of keys and algorithms

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- `PrivateKeyReadOptions::byte_limits(input: usize, decoded: usize)`, `Pbes2Limits::new(usize, u32, u32, bool)` and
  `PssParams::new(hash, mgf1_hash, salt_len)` have neighbours that can be swapped. For PSS the pair is named when read
  (`NamedDigests { message, mask }`) and not when written. `allow_cbc: bool` could be the set of `CipherChoice`s.
- `pbes2::Password` and `Plaintext` exist so that the two cannot be confused. The typed layer above drops
  them: `to_pkcs8_der_encrypted(password: &[u8], ..)`, `from_pkcs8_der_encrypted(der: &[u8], password: &[u8])`,
  `PrivateKeyReadOptions::password(&[u8])`. The one call where DER and password are adjacent is the unprotected one.
- PEM labels: writing takes `Into<CheckedPemLabel>`, reading takes `AsRef<str>`. A label that no block can have
  (`"PRIVATE KEY "`) is a silent "not found" when reading and an error when writing. Use one type for both.
- `HandshakeSigner::public_key_spki() -> Option<Vec<u8>>` returns DER that `LocalSigner` encodes from an
  `AnyPublicKey` and `Identity::with_signer` parses back. `Option<AnyPublicKey>` moves the parse error
  (`ConfigError::SignerKey`) to the driver that read the bytes.

## STR-050 - Failures of keys and X.509 that are too coarse to branch on

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- `der::Error::Malformed` covers a reserved tag, a negative integer, a leading zero, a bad BOOLEAN, unsorted sets, an
  unsupported PKCS#8 version and a wrong OID for PSS. A key file that fails says "malformed DER value", without a
  position or a field. X.509 has `Fault` for this. An offset and the expected construct would do for keys.
- `x509::Error::UnsupportedAlgorithm` means unknown OID, wrong kind of key, forbidden by a PSS restriction, SHA-1 PSS
  defaults, X25519 asked to sign, and a signer that does not match a prepared document (`SignatureAlgId::sign`).
  Its text has an "or" in it. `KeyMismatch` and `ReadError` from STR-042 split it.
- `PublicKeyError` has `UnsupportedAlgorithm` for an unknown kind of key and for an unknown curve. The OID is known at
  that point and is not handed on, so an operator is not told which one. Printing it needs the usual care, a typed
  field does not.
- `x509::fault` is written with `described!`, copied into `straumr-diagnostics::certificate`, and connected by the
  lists in `tls/pki/rule.rs`. For `Fault` that is exhaustive. For `der`, `rsa`, `ec` and `mldsa` it ends in `_ => Other`,
  and four `ec::Error` variants have gone there (`PublicKeyMismatch`, `Sec1Version`, `MissingCurve`,
  `ConflictingCurves`). With STR-032 those leave `ec::Error`, and the enums can be closed.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`x509::Error` is one enum for reading, writing, signing, verifying and policy.

- **`UnsupportedAlgorithm`** means: unknown OID; key kind and algorithm do not go together; an X25519 key was asked to
  sign; the signer is not the one the document was prepared for; PSS parameters are absent. The comment on
  `Unverified` says that the error alone does not tell.
- **Typed to untyped and back.** `SignatureRefusal` becomes `Error` becomes `OcspCheckError` in `authenticate`
  (`OcspCheckError::from(Error::from(refusal))`), where `From<Error>` calls itself "the one place that tells a refusal by
  the policy from what cannot be used by anybody". `AdmissionFailure` is flattened into `Unverified::Unchecked(Error)`
  in the same way. `platform_staples::of_check` then has to match `X509(Error::UnsupportedAlgorithm)`.
- **`Malformed(Fault)`** covers both "the peer sent this" and "you asked to issue this". `HostName`,
  `WildcardAddress`, `SerialZero`, `SerialTooWide`, `CrlNumberTooWide`, the distribution point rules, `BlankPart`,
  `Blank` and the SCT length rules can only be the caller's. They are nevertheless in the vocabulary of what a
  verifier reports about a peer, in `tls/pki/rule.rs` and `straumr-diagnostics`.
- **`Prepared*`** return `Error` for certificates, requests and OCSP, and `CrlError` for CRLs. `PreparedOcsp::finish`
  drops the row index and has an `unreachable!` for what it cannot convert.

Proposed: `ReadError { rule or limit, place }`, `IssueError` (caller input, entropy, signing) and `SignatureVerdict`
(`Unknown`, `Refused(SignatureRefusal)`, `Mismatch`, `Invalid(cause)`), with the document errors around them.

## STR-051 - Raw DER slices with different meanings, side by side

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

The strongest case, since a swap compiles and the result is a plausible failure:

| Item | Arguments |
|---|---|
| `Sct::signed_data_for_precert` (public) | `issuer_spki_der: &[u8], tbs_der: &[u8]` |
| `OcspResponse::check_for_cert_with_issuer_info` (public) | `issuer_name_der: &[u8], issuer_spki_der: &[u8]` |
| `Pair::platform`, `Pair::edge`, `Pair::of` | issuer name of the child, subject and SPKI of the issuer |
| `checked_status`, `signers`, `names` in `ocsp/verify.rs` | the same |
| `build_tbs_raw`, `TbsInput` | five encoded fields |
| `Admitted::new` | `tbs: &[u8], signature: &[u8]` |

`ocsp.rs` already wraps `IssuerName<T>` and `KeyBits<T>` for exactly this reason, but privately and only for the
last step. `checked.rs` has `ValidatedName` and `SubjectKeyInfo`, also private, and hands out bare slices.

Proposed, owned by `x509`: `NameRef<'a>` (a checked `Name` element), `SpkiRef<'a>` (framed as an SPKI, with
`key_bits()` and `sha256() -> SpkiSha256`), `TbsRef<'a>`, `SignatureRef<'a>`. `Name` and the certificate give the
borrowed forms. Then `== EMPTY_NAME` on slices (four times in `checked.rs`, once each in `parse.rs` and
`tls/pki/name_constraints.rs`) becomes `is_empty()`.

## STR-052 - Fingerprints can be minted without saying of what

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`CertSha256` and `SpkiSha256` exist in the crate, but:

- `Certificate::sha256_thumbprint` returns `[u8; 32]`, and callers write
  `CertSha256(cert.sha256_thumbprint())`.
- `CertSha256(sha256(der))` is spelled out in `store.rs` (twice), `presentation.rs`, `roots.rs`, `system/path.rs` and
  `system/machine.rs`. `SpkiSha256(sha256(..))` is in `keys.rs`, `store.rs` and `ocsp/verify.rs`.
- The tuple fields are public, so any digest becomes either.

Give each one constructor from the thing it is a digest of, and return them from the certificate. `LogId` is the
SHA-256 of an SPKI too, and could be made from an `SpkiSha256`.

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`CertSha256(pub [u8; 32])` and `SpkiSha256(pub [u8; 32])` (`roots.rs`) have public fields and no constructor from
the thing they digest. So `CertSha256(sha256(x))` is written out in `store.rs` (twice), `presentation.rs`,
`system/machine.rs`, `system/path.rs` and `roots.rs`, and any `x` compiles. A user has to do the same for
`distrust_cert_sha256` or `IssuerPolicy::only_private_p256`, and `Certificate::sha256_thumbprint` returns
`[u8; 32]`.

`SpkiSha256` also has two meanings:

- the digest of the SPKI *as encoded* (`check_distrust_spki`, `Pair::issuer_digest`),
- the digest of the *canonical re-encoding* (`IssuerKey::canonical_spki`, `KeyId`).

`check_distrust_spki` depends on the difference, and only comments say so.

`Trail::issuers: Vec<[u8; 32]>` (`judgement.rs`) takes certificate fingerprints from `SearchDetail` and SPKI
digests from `staple_skipped`, and hands out one numbering for both. They do not collide today, because a
platform search emits only the second kind. Nothing enforces that.

*Proposal.* Add `CertSha256::of_der`, `SpkiSha256::of_der` and `from_bytes`, and make the fields private.
`Certificate::fingerprint()` should return `CertSha256`. Make `KeyId` the digest of a canonical key and not a
wrapper around `SpkiSha256`. Let `Trail` key on an enum.

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

One type for three different values: the hash of an SPKI as it was sent (`Pair::issuer_digest`), of the canonical
re-encoding (`IssuerKey::canonical_spki`), and of a pin that somebody typed. `check_distrust_spki` has to know which it
holds and tries two of them for EC. The event for a skipped staple reports the first, while the memo beside it uses the
second. Make the canonical one a type of its own (`KeyId` nearly is, and hands out the inner value again), and
have it computed from the key without its restriction, which also gives `certifies` and distrust one meaning of "same
key" (CON-032).

## STR-053 - Key identifiers

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`subject_key_identifier()` returns `Vec<u8>`, `authority_key_identifier(&[u8])` and `subject_key_identifier_raw(&[u8])`
take any bytes, empty included. Passing the SPKI or a SHA-256 fingerprint compiles. A `KeyIdentifier` type with
`of(&AnyPublicKey)` and a checked `from_bytes` fixes that.

## STR-054 - Three encodings of an SCT list, all `&[u8]`

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`parse_sct_list` wants the TLS bytes, `sct_list_from_extension` wants them in an OCTET STRING,
`Certificate::sct_list_extension` returns the latter, `extension::sct_list` takes the former and checks nothing, and
`serialize_sct_list` takes `&[Sct]` although `SctList` is the checked type. `Certificate::embedded_scts()
-> Result<Option<SctList>>` and `extension::sct_list(&SctList)` leave no byte strings to confuse.

## STR-055 - Durations and skip counts

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `OcspCheckOptions::with_max_age(u64)`, `DEFAULT_MAX_AGE: u64` and `MissingNextUpdate::AtMostSeconds(u64)` are
  seconds by comment only. SCT timestamps are milliseconds. Use `Duration`.
- `path_len: Option<u32>`, `require_explicit`, `inhibit_mapping`, `inhibit_any_policy(u32)` and `PolicyLimits` are all
  RFC 5280 certificate counts that saturate at `u32::MAX`. `certificate_count` applies that, and every doc comment
  repeats it. A `CertificateCount` would carry it. `PolicyCounters`, `PolicyConstraints` and `PolicyLimits` are three
  shapes of the same numbers.

## STR-056 - X.509 states that callers have to ask for

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- **`OcspCertStatus` as the success value.** `check_for_cert` returns `Ok(Revoked)`. The example in the documentation
  of `OcspCheckOptions` calls `.unwrap()` and drops the status. None of these is `#[must_use]`. At the least return
  `VerifiedStaple` from all variants (three of four throw away who signed), and give it `require_good()`.
- **The issuer's key usage in OCSP.** `check_for_cert_with_issuer_info` asks in prose that the caller "establish the
  issuer's key usage independently" and then uses `Usage::Established`. A parameter that is either
  `IssuerUsage::Certificate(KeyUsage)` or `IssuerUsage::VouchedForByCaller` says where it came from.
- **`Validity`** has public fields and may be inverted. That it is ordered is asked in `SigningWindow::new`,
  `loopback_profile` and `Frame::read_tbs`. `Validity::new -> Result` with private fields leaves only the reader.
- **`SubjectAltNames::count == 0`** stands for "no SAN extension" in `Names::select` (`tls/pki/name_constraints.rs`).
  It holds only because the reader refuses an empty list. `CertFields::san` should be an `Option`.
- **`Prepared*::finish(&[u8])` and `CertSigner::sign_with_rng -> Vec<u8>`.** The signature loses its algorithm, and the
  comment says that nobody checks that the document was prepared for this signer.

## STR-057 - `x509` and `signature_registry` are outside the panic lints

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

**`x509` is outside the panic lints.** `lib.rs` denies `expect_used`, `panic`, `unreachable` and `unwrap_used` for
`tls` and `stream`, because what a peer sends must not end in a panic. `x509` and `signature_registry` parse the
peer's bytes and are not covered. `x509` has non-test `expect`, `assert!` and `unreachable!` in `cert/parse.rs`,
`cert/parse/inspection.rs`, `name.rs`, `crl.rs`, `signed.rs`, `serial.rs`, `time.rs`, `extension.rs` and
`ocsp/build.rs`. I found none that a peer can reach. The types below remove most of them.

## STR-058 - Two certificate types in place of one lazy one

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Certificate::from_der` checks that the bytes are one SEQUENCE. Everything after that follows from this choice:

- About thirty public accessors return `Result`, and `crl.rs`, `csr.rs` and `ocsp.rs` do not have that problem. The
  comment on `CertificationRequest` states the principle: "one with a fault in that never exists".
- Errors are threaded to keep their order: `read_dates(issuer: Result<(), Error>, der)`,
  `check_subject(dates: Result<Validity, Error>, der)`, four `OnceLock<Result<..>>` in `Fields`, and `Located::locate`
  with three closures.
- `subject_public_key` fails because of an unreadable date, since `spki_der` asks for names and validity first.
- The same certificate has these views: `Certificate`, `StrictCertificate`, `ParsedCert`, `CertFields`, `Frame`, `Tbs`,
  `Located`, `Inspection` with `Fields`, `Parts`, and `subject_and_key_bits`.
- Three reference-counted handles to the same bytes are kept per certificate (`Document`, `Fields`, `KeptEnvelope`), and `place` recovers
  offsets by comparing pointers.
- `Identity::checked` reads each certificate strictly, then again leniently with a copy of the DER.

Two uses are real: a certificate that this crate relies on or issued, and one that somebody wants to look at however
broken it is. Make them two types.

- **`Certificate`**: read once, completely, at construction, like the other three documents. Shared DER, ranges,
  infallible accessors, the key already parsed. A borrowed `CertificateRef<'a>` takes the place of `StrictCertificate`,
  `ParsedCert` and `CertFields`, and the path search uses that. `check_well_formed` and `parse_der` are gone.
- **`CertificateInspection<'a>`**: finds the fields and answers each question by itself, `Result` per field, with no
  dependence of one on another. It also serves `partial::Parts`, `subject_and_key_bits`, the hint of a subject for a
  rejected issuer, unsigned certificates of RFC 9925, and whoever displays certificates.

The tolerance that is needed above the leaf of an identity ("what a strict reader minds is no fault above the leaf") is
exactly the second type.

One thing has to be decided and not lost: `check_well_formed` lets a certificate with an unknown key or signature
algorithm pass, and `parse_der` does not. In the new `Certificate` the key should be a
`SubjectKey { Known(AnyPublicKey), Unknown(SpkiRef) }`, as the CSR does by deferring it.

`straumr-crypto`'s `Reader` should report positions, so that ranges are read and not reconstructed. That removes
`place`, `checked_range` and their `expect`.

## STR-059 - Move responder authorization and the budget out of `x509`

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`x509/ocsp/verify.rs` imports `tls::pki::profile::CaRole`, and `x509/signed.rs` imports `tls::pki::limits`. `tls::pki`
in turn imports most of `x509`. The header of `ocsp.rs` says "The PKI layer authorizes the signer in
`OcspResponse::check_for_cert_with_options`", which is a method in `x509`.

What is in `verify.rs` is path policy: roles, purposes, critical extensions, delegation, who may sign for whom. The
trait `SignerFailure`, its `kind()`, the generic `E: From<OcspCheckError>`, the `charge` callbacks and the split between
`check_pair`, `evaluate` and `authenticate` exist because the evaluator does not know its real caller's error type.

Move to `tls/pki/ocsp.rs`: `verify.rs`, `OcspCheckError`, `OcspCheckOptions`, `VerifiedStaple`, `OcspSigner`,
`SignatureBudget` and `Exhausted`. In `x509/ocsp.rs` remain the document, its builder, the signature check, and "which
rows are about this certificate". The current split between `revocation.rs`, `platform_staples.rs` and `verify.rs` then
becomes one module with two callers.

`CaStatus::permits` is an inherent method of an `x509` type written in `tls/pki/profile.rs`, and
`SubjectAltNames::verify_hostname` one in `tls/pki/identity.rs`. They are policy, are in the right file, and should be
functions of `CaRole` and of the matcher.

## STR-060 - Issuance around an `Issuer`

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

There are sixteen public functions that give a certificate: `issue`, `issue_with_sans`, `issue_general`,
`issue_with_extensions`, `issue_from_csr`, `self_signed`, `self_signed_with_sans`, `self_signed_general`,
`self_signed_with_extensions`, `prepare`, `prepare_general`, `prepare_from_csr` and four for loopback identities.
Several need `#[allow(clippy::too_many_arguments)]`. `issuer` and `subject` are both `&dyn ToName` next to each other.

More important, nothing connects the signer with the name. The documentation asks that `issuer` be the subject of the
CA's certificate and that the signer hold its key. The same holds for `CrlBuilder::new`. A swap or a stale name gives a
document that no verifier links, and nobody notices at issuance.

Proposed:

- `Issuer::from_certificate(&Certificate, CertSigner) -> Result<Issuer, IssueError>`: the key matches, and it knows the
  name, the key identifier, the CA status, the usage and the constraints. `Issuer::self_signed(name, signer)` for roots.
- `issuer.certificate(Profile)`, `issuer.crl(..)` which requires `cRLSign`, `issuer.ocsp(..)`. The AKI follows from the
  issuer, which fixes BUG-013. Path length and validity can be checked against the issuer.
- `Profile` with subject, key, validity, serial, role, hosts and extra extensions. A CSR's `AuthorizedRequest` makes one.
- One `Prepared<D>` for the four documents, in place of `PreparedCertificate`, `PreparedCrl`, `PreparedRequest` and
  `PreparedOcsp`. These differ in one real decision: a request verifies the signature it is given (it has the key at
  hand), the other three only say in a comment that they do not. If `Prepared` knows the public key, `finish` verifies always.

`OcspResponseBuilder::delegated_responder_cert(Vec<u8>)` takes bytes and reports a bad one at signing time, next to
arguments that are `&Certificate`. It would take a `Certificate`.

## STR-061 - Limits of X.509 should be with their owners

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`x509/limits.rs` holds, besides X.509 limits: `REVOCATION_FETCH` (Windows), `EXTRA_ROOTS`, `ROOT_BUNDLE_BYTES`,
`HASHED_ROOT_BYTES` and the `ROOT_LOAD_*` family, `DETAILS` (how much a search may tell), and the RSA sizes of the
signature policy. Its users are `system/`, `roots/`, `tls/pki/error.rs`, `tls/pki/judgement.rs` and
`signature_registry/`. They should be next to those. The header explains that a check in `brokkr.toml` wants numbers in
one file. That rule can name several files, and should not decide the module boundaries.

`ParseBudget::records` counts CRL entries, OCSP rows plus certificates, or the extensions of a request, and nothing for a
certificate. For a CSR it can never matter at the standard value, since the extension limit is 64. It is a CRL and OCSP
number, and would be clearer as a field of those readers' options. The four functions `from_der`, `from_der_with_budget`,
`from_pem` and `from_pem_with_budget` are written out for each of the four documents. A `Document` trait with one
`decode` and the PEM label would hold them.

## STR-062 - X.509 and the PKI are layers of their own and should be crates

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`x509` uses from the rest of `straumr-tls`: `ident`, `described`, `signature_registry`, and the two edges into `tls::pki`
that STR-059 removes. `signature_registry` uses `tls::codec::SignatureScheme` and `ProtocolVersion`, and `x509::Error`.

After STR-059 to STR-061, `x509`, `signature_registry` and `ident` can become `straumr-x509`, with `SignatureScheme` moved there
as the number that it is. Path validation can stay in `straumr-tls` or follow later. What it buys: a CA, a CSR tool or an
OCSP client does not build a TLS stack with drivers; the direction of dependencies is checked by the compiler; and the
panic lints get a natural place. The cycle between `x509` and `signature_registry` (each uses the other's types) is
harmless inside one crate. To cut it, the registry should have its own error, which STR-050 asks for anyway.

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

The module edges go in circles:

- `x509/ocsp/verify.rs` and `x509/cert` tests use `tls::pki::profile::CaRole`, and `profile.rs` has an
  `impl CaStatus` for the `x509` type.
- `x509/signed.rs`, `SignatureBudget::new`, reads `tls::pki::limits::VERIFY_LIMITS`.
- `x509/limits.rs` holds `DETAILS` (diagnostics of the path search), `ROOT_LOAD_*`, `EXTRA_ROOTS` and
  `REVOCATION_FETCH` (Windows), none of which is about parsing.
- `x509/partial.rs` exists for `system/` alone.
- `signature_registry` takes `SignatureScheme` from `tls::codec` and is used by `x509`.
- `tls/pki/verify.rs` takes `NameCheck` from `tls::config`, which re-exports it from `tls::trust`, which uses
  `tls::pki`.
- `tls/pki/store.rs` calls `crate::roots::imposed_names` through a function pointer in `Origin::BUNDLE`, and
  `roots.rs` calls `RootCertStore::admit` with `Origin::BUNDLE`.
- `tls/pki` returns `tls::Error`, `ConfigError` and `PolicySetting`.

Yet nothing in path validation needs TLS. `CertificatePolicy` is an offline API, and limbo tests it as one.

*Recommendation: a big move.* A crate `straumr-pki` with

```
names/       DnsName, ReferenceName, host comparison, public suffixes
x509/        documents (as now)
signature/   registry and policy, without TLS schemes
path/        profile, rules, presentation, search, judge, constraints, policies
revocation/  CRL store, OCSP evaluation, evidence windows
trust/       RootCertStore, distrust, anchors
roots/       bundle, PEM, installed files
system/      Windows and macOS
```

`straumr-tls` keeps `Trust`, `ClientAuth`, the mapping to alerts, the scheme code points and the handshake's use of
it all. What has to be cut:

1. `pki` returns its own refusal type, and `CertificateError` with its alert is built in `straumr-tls`.
2. `SignatureScheme` and `find_by_tls_scheme` stay in TLS, as a table over `AlgorithmId`.
3. `IssuerPolicy::resolve` gets its own error in place of `ConfigError`.
4. `NameCheck` moves down, as the `NameRule` of CON-043.

What this buys: the direction of dependencies is checked by the compiler, a certificate tool does not compile two
handshake engines, and the proxy no longer depends on a TLS crate for a list of suffixes. If a crate is too much
now, do the four cuts inside `straumr-tls` and move `pki`, `roots` and `system` beside `x509`. The cuts are most of
the value.

## STR-063 - Files of `x509` with several jobs

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- **`x509/cert/parse.rs`** (1232 lines): the public API of `Certificate`, the TBS layout, decoders of policies, purposes
  and mappings, and the whole reading of `GeneralNames`, which the CSR uses as well. The decoders belong beside their
  encoders. Today `key_usage` and `basicConstraints` have both halves in `extension.rs`, name constraints are written in
  `extension.rs` and read in `name_constraints.rs`, and policies are written in `extension.rs` and read in `parse.rs`.
  One module per extension (`extension/{basic, usage, names, constraints, policies, ..}.rs`), each with type, reader,
  writer and round-trip test.
- **`x509/extension.rs`** (1169 lines): the kinds, the public types, all writers, the reader of the generic list.
- **`x509/ocsp.rs`** (1167 lines): two error types, options, nonce, response, row reader, hash, target.
- **`x509/csr.rs`** (1348 lines), of which about 860 are tests, inline. Its siblings have a `tests.rs`.
- **`x509/mod.rs`**: `StrictCertificate`, the error of everything, `ParseLimit`, `UnsupportedExtension`, and tests of
  `tls::pki::profile`.
- **`x509/cert/build.rs`** has two tests between its functions. Other files end with a loose `debug_omits_payloads`.

`use super::*` in `checked.rs`, `inspection.rs`, `crl/build.rs` and `ocsp/build.rs` makes these files parts of their
parents and hides what they depend on.

## STR-064 - Tests of `x509`

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `x509/cert/parse/tests.rs`, `tests/tbs.rs`, `cert/build/tests.rs`, `extension/tests.rs`, `mldsa_tests.rs` and
  `x509/mod.rs` test path validation (`CaRole`, `RootCertStore`, `CertificatePolicy`, `Identity`). They are here because
  the fixtures are, and hold the wrong-way edge in place. Move them to `tls/pki` or to `crates/straumr-tls/tests`.
- `structure_tests.rs` puts the same faults into all four documents and is the best test of the design. It has to
  special-case the certificate ("the only one that can exist with a fault"), and map three spellings of an algorithm
  mismatch. After STR-058, CON-039 and STR-050 those cases go away.
- `build_tbs_raw` and `legacy_extensions` are test helpers in production files, used from `tls/`. With `PreparedOcsp`
  built from its fields in tests, they show the need for one unchecked assembler for all four documents, in a test module.
- `STRICT_READS` and `STRUCTURE_READS` are counters in production code that tests use to see that nobody reads twice.
  With STR-058 there is nothing to count.

## STR-065 - Costs in reading X.509 documents

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

None of these is measured.

- `OcspSingleResponse` allocates two vectors, an OID and possibly a serial for each row, for up to 262,144 rows, though
  almost always one row matters. The CRL reader keeps ranges and decodes on demand. The same would do here.
- `SerialIndex` keeps a `Range<usize>` (16 bytes) per entry. An offset of 32 bits and a length fit in 8, which halves
  what is resident for a large CRL.
- `VerifiedStaple` with a delegated signer copies the whole certificate (`into_certificate`). Shared DER avoids it.
- `Name::rdns` builds nested vectors for each call, and `check_for_signing` and `attributes` go through it.

## STR-066 - Positions in chains: seven index spaces, all `usize`

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`ChainIndex`, `OcspIndex` and `CrlIndex` exist in `straumr-diagnostics/src/ids.rs`. The public
`CertificateError` uses the first two. Inside, everything is `usize`, and the conversion happens only in
`From<Fault> for CertificateError` (`tls/refusal.rs`).

| Meaning | Where it is a bare `usize` |
|---|---|
| entry in the peer's chain | `Fault::position`, `Staple::first`, `Occurrence::first`, `Presentation::first_sent`, `IssuerView::position`, the `position` parameter of `check_revocation` |
| entry whose OCSP response it is | `Fault::ocsp_position`, `Staple::entry`, `StapleVerdict::entry`, `StapleChecks::check(entry, ..)` |
| certificate inside an OCSP response | `StapleVerdict::signer: Option<usize>`, where `None` means "the issuer" |
| height on a platform's path | `CandidateId::Platform(usize)`, the closure `identity(height)` in `verify_chosen` |
| extra root | `TlsSystemDetail::SettingsPresent::index` and `SettingsFailed::index` |
| issuer, numbered within one search | `issuer: usize` in `TlsPathRejected`, `TlsCrlSkipped`, `TlsStapleSkipped` |
| PEM block | `SkippedPem::index`, `PemCrls::skipped`, `Skipped::index` (see CON-030) |

These are adjacent and can be swapped without a compile error:

- `Fault::stapled(reason, position, entry)`
- `SignatureWork::staple_skipped(entry, child_index, ..)`
- `Trail::staple_skipped(index, child_index, ..)`
- `authenticate_staple(entry, signer: Option<usize>, ..)`

In one enum, `TlsSystemDetail`, the field `index` means a chain entry in `IntermediateOmitted` and an extra root
in `SettingsPresent`.

*Proposal.* Use `ChainIndex` and `OcspIndex` from `Presentation::new` onwards, so only that constructor mints
them. Give the events the same types, plus `ExtraRootIndex` and `IssuerOrdinal`. Replace `signer: Option<usize>`
by `CandidateSigner` or a key derived from it.

Related: `system/windows/decision.rs` has its own `ChainIndex`, which means "which simple chain in the
`CERT_CHAIN_CONTEXT`". `windows/binding.rs` uses it (`decide::Refusal::place`) in the same functions as
`crate::tls::ChainIndex`. Rename it `SimpleChain`.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`ChainIndex` and `OcspIndex` exist and `CertificateError` uses them. The accessors that take the
position do not: `PeerCertificates::ocsp_response(index: usize)` and
`Connection::peer_ocsp_response(index: usize)`, although `CertificateError::ocsp_position` says it is
"for" the first of these. The indices in `ConfigError::Identity*` and `IdentityExclusion` are plain
`usize` too. The two types are defined in `straumr-diagnostics` and re-exported from `tls`; they are
facts of X.509 and belong in the TLS crate, with a conversion for events.

## STR-067 - Booleans that stand for a role in trust decisions

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

- **`exact: bool` and `self_issued: bool`** in `TrustAnchor::grant(exact, self_issued)`, and `allows_extra(exact)`,
  which hard-codes `self_issued = true` because "platform extras are checked on admission". That check belongs in
  a type. Better still, the question should not reach the caller. If the leaf *is* the anchor, `self_issued` is a
  property of the anchor. Decide it in `TrustAnchor::new` and store one of `Issuer`, `IssuerAndPin`,
  `SelfIssuedPin`, `ExternalPin`. Then `grant` needs only "is this the leaf itself", `issues()` is a match, and
  `allows_extra` disappears.
- **`explains: bool`** in `Work::refuse` and `Fault::remember_search`. `Phase { Search, Explain }` exists. Every
  call of `refuse` in `search.rs` (six) turns it into a bool with `matches!(route.phase, Phase::Explain)`. Pass `Phase`.
- **`supplied: bool`** in `platform_leaf(der, name, check, supplied)`. The caller in `trust.rs` passes `false`
  with a comment. Pass a two-variant enum, or the matched `&Extra`.
- **`BoundIssuers { unrestricted: bool }`**, whose field `search_anchors` also reads directly (see CON-045).
- **`ClientAuth::new(roots, required: bool)`**, public. `Required` and `Optional` would say it at the call site.
- **`Server::import(index, separate_responses: bool, ..)`** and `response_forwarded: Option<bool>`, a tri-state
  whose three meanings are in a comment. Use `ResponseRoute { None, WithEntry, Separately }`.
- **`Report { chains: usize, length: usize, .. }`** in `windows/decision.rs`: two adjacent counts of different
  things. All that is asked is "one simple chain?" and "is the leaf also the end?".

## STR-068 - The platform's code is typed in one place and lost in the other

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`system/failure.rs` has `PlatformCode { Windows(u32), MacStatus(i32), MacEvaluation(isize), OtherDomain(isize) }`.
It is used only when a call *failed*. When the platform *refuses*, the code becomes
`CertificateReason::Verifier { code: Option<i64> }` (`pki/error.rs`), and `TlsSystemVerdict::MacOsRefused`
carries `Option<i64>` too. A caller who wants to branch has to know which OS produced the number, and
`with_reason` drops it wherever a closer reason is found. `CertificateReason::Verifier` should carry
`Option<PlatformCode>`.

In the same file, `PlatformOperation` lists CryptoAPI and Security.framework calls together with four things that
are no calls: `Length`, `ServerName`, `VerificationTime`, `ReadPath`. `PlatformError`'s `Display` already branches
on three of them. Better:

```rust
enum PlatformError {
    Call { call: PlatformCall, code: Option<PlatformCode> },
    /// We could not put the question.
    Input(UnaskableInput),
    /// The answer was not laid out as documented.
    Answer(UnreadableAnswer),
}
```

`macos/decision.rs` also has a bare `-67671` in the match of `verdict`, while every other code there has a name.
Because it has none, `status_codes_match_security_headers` does not check it. Trust-settings domains are bare
`u32` (`USER`, `ADMIN`, `SYSTEM`), in the event as well.

## STR-069 - `NativeRoots` can say contradictory things

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`roots.rs`, `NativeRoots`, has `accepted`, `loaded`, `rolled_back`, `stopped: Option<SkipReason>`, a private
`source_error: Option<(RootSetting, usize, Arc<io::Error>)>`, `summary` (which has `aborted: bool`) and `skipped`.
Only a few combinations occur:

- `source_error` is set only together with `stopped`, and it re-encodes the same reason as an `io::Error`.
- `aborted` equals `stopped.is_some()`.
- `rolled_back != 0` implies `stopped` and `accepted == 0`.

`outcome()` works the real state out by precedence, and `#[must_use]` tells callers to ask it.

`SkipReason` holds two vocabularies: why an *entry* was skipped (`Pem`, `Refused`, `TooLarge`, ...) and why the
*load* stopped (`LoadLimit`, `RequiredSource`). The second kind never appears in `skipped`.

*Proposal.*

```rust
enum RootLoad { Committed(LoadReport), RolledBack { why: LoadStop, report: LoadReport } }
enum LoadStop { Limit(RootLimit), Required(RootSetting), Unreadable { setting, ordinal, cause } }
```

with `SkipReason` for entries only. `outcome()` and most of `RootsError` then fall away.

## STR-070 - Failures of trust that lose their type on the way out

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

- **`CertificatePolicy::verify_server_chain`, `verify_server_path` and `verify_client_chain` return
  `tls::Error`.** Only `Error::Certificate` can come out: `verify_server` and `verify_client` produce nothing else,
  and name and time are parameters. The limbo harness has a `Verification::Failed(Error)` arm for the impossible
  rest (`tests/limbo/run.rs`). Return `CertificateError`. Inside `pki`, return `Fault`.
- **`SystemTrust::new` and `with_extra_roots` return `io::Result`** with `ExtraRootError` or `RootsError` boxed in
  the payload, to be found by downcast. `RootCertStore::native` does the same, while its sibling
  `RootCertStore::configured` returns `RootsError`. Use a `SystemTrustError { Extra(..), Roots(..) }` and keep
  `From<..> for io::Error`.
- **`StoreError` is one enum for two stores.** A `RootCertStore` never returns `Crl`, and a `CrlStore` returns
  nothing else (it could return `CrlError` directly). Split it.
- **Acceptance says nothing.** The offline checks return `()`. Which anchor the path ended at, and whether any
  revocation evidence was consulted, is known in `PathState` and thrown away. An operator who asks "did my CRL
  count?" can learn it only from a refusal.

## STR-071 - Staples as a parallel list

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`Stapled::ocsp: &[Option<Vec<u8>>]` is matched to the chain by position and may be shorter.
`ServerCertificates` keeps the same pair of lists, and `Presentation::new` checks that the second is not longer.
If it is, the answer is `CertificateReason::Limit(PathLimit::CertificateCount)`: a programming error reported as
the peer sending too many certificates. One list of `Entry { der, response }` cannot get out of step.
`CertificateList` (`tls/codec/certificate.rs`) already reads the message that way and then takes it apart.

`CertChain` ("nonempty") is taken apart to `&[Vec<u8>]` before the verifier, so `check_chain_size` tests for
emptiness again. Let `Presentation::new` take entries that are nonempty and within the limits, and have the
public offline functions build one.

## STR-072 - Smaller axes of trust

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

- `SearchDetail::PathRejected { issuer: [u8; 32], anchor: bool }` could take the `Issuer` it came from.
- `Work::edges` and `Work::refused`, and `SignatureWork::crls`, are `Vec`s of tuples searched linearly. They are
  small maps with a compound key.
- `CandidateId::at_height(height, presented)` is called as `at_height(index, Some(index))` in `search`, where the
  first argument is ignored. Two constructors would say what is meant.
- `CaRole` has the variants `Leaf` and `OcspResponder`. It is a certificate's role, not a CA's: `CertRole`.

## STR-073 - `search.rs` does five jobs

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

1300 lines: the state and budget of a search (`Work`, `SignatureWork`), RFC 5280 path state (`PathState`),
discovery (`Discovery`), the walk, and the judgement of a finished or foreign path (`start`, `step`, `check_edge`,
`check_completed`, `verify_chosen`).

The seam is already visible: `verify_chosen` uses `start`, `step` and `check_completed` without any searching. So
split into:

- `judge.rs`: "does this path hold", with `PathState`, edges, staples and issuer rule. The search and the platforms
  both use it.
- `search.rs`: which paths to try, in what order, within which bounds.
- `work.rs`: budgets and memo tables. `SignatureWork` is used by `revocation.rs` and `platform_staples.rs`, and
  `name_constraints.rs` takes the whole `Work` for one counter.

`search_anchors` is the hardest function in the scope. It finds paths, and when it fails it runs a second,
differently ordered search to find out *why* (`Phase::Explain`), because the first one leaves out what the issuer
policy forbids. In that phase `Outcome::Holds` "cannot happen" and is a `debug_assert!`. Split it into
`find_path(..) -> Result<Path, Findings>` and `explain(findings) -> Fault`, where the second cannot return an
accept by its type.

## STR-074 - `roots.rs` is four modules

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

It has: the fingerprint types, the limits Mozilla imposes (`imposed_names`), PEM loading, the bundled roots, and
*all* report and error types of the installed roots with their `Debug`, `Display` and `Error`. The code that fills
those reports is in `roots/native/`. That split is why 42 lines name the `system-trust` feature.

*Proposal.* `fingerprint.rs`, `bundle.rs` (webpki, `imposed_names`), `pem.rs`, and `installed/` with its reports,
the whole module gated once. `native.rs` starts with four items before its `use` lines, and `transaction.rs` calls
back into `load_with`, which calls `transaction::run`. Merging the budget, the reader and the transaction by
responsibility would remove both.

`RootCertStore` has inherent `impl` blocks in `store.rs` and `roots.rs`. The store therefore *knows* its sources
(`mozilla`, `native`, `configured`, `add_native_roots*`). Turn it around: a source loads *into* a store
(`MozillaRoots::load`, `RootPlan::load`), and the store knows only certificates and grants.

`Origin(fn(CertSha256) -> Option<NameConstraints>)` is a function pointer with two values. Make it
`enum Origin { Operator, Bundle }`.

## STR-075 - The platform code: good seam, too many gates

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

The split into `binding.rs` (unsafe) and `decision.rs` (pure, tested on any host) is right, and so is
`PathVerifier`. What disturbs:

- **One condition is written out everywhere:** `all(feature = "system-trust", any(windows, target_os = "macos",
  test))` in `pki/mod.rs`, `verify.rs`, `search.rs`, `store.rs`, `presentation.rs`, `judgement.rs`, `trust.rs`,
  `x509/ocsp/verify.rs` and `signature_registry`. Put everything the platforms need from `pki` into one module
  `pki/platform.rs` (it would hold `platform_leaf`, `supplied_path`, `SuppliedPath`, `StapleChecks`, `Pair::platform`
  and the two `Judgement` methods) and gate that once.
- **`Extra` has fields that exist per platform**, and `Extra::from_input` contains `drop(der)` and
  `let _ = validity` to silence the others. `validity` serves only the check for an expired pin in
  `macos::decision::anchors`. That check looks redundant: if macOS accepts because of the pin, `verify_chosen`
  checks the leaf's validity at the same time. Without it the only change should be the reason, in the case that
  macOS refuses by itself. It needs a run on macOS to confirm.
- **`Backend::BuiltIn` and `Backend::Platform` in one `SystemTrust`:** on Linux it is a `RootCertStore` with a list
  of skipped files. `Trust::installed` exists only for it. Fine as public API, but it could be
  `Trust::roots(..)` directly.

## STR-076 - State of trust apart from its behaviour

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

- `SubjectAltNames` is an `x509` type and its `verify_hostname` is implemented in `pki/identity.rs`. The same goes
  for `CaStatus::permits` in `profile.rs`. Both are methods on somebody else's type, and each is a rule of the
  verifier. Make them functions of the verifier, or move them down.
- `name_constraints.rs` holds `name_key`, `dn_rdns` and the string preparation of RFC 4518, which the CRL store uses
  too. That is comparison of distinguished names, and belongs with `x509::Name`. As it stands `crls.rs` depends on
  name constraints for no reason of its own.
- The comparison of hosts has three standards: `ReferenceName::parse` for the host of a mailbox,
  `ComparableHost::parse` for that of a URI, `is_plain_host` for constraints. A mailbox at `-a.example` is refused
  under any mail constraint and a URI at `-a.example` is compared. Both fail closed, but nobody chose the
  difference. `ComparableHost` should be the only input of `host_in_subtree`, and it should carry the stripped
  trailing dot, which is now stripped in `dns_in_subtree`, `host_in_subtree`, `email_in_subtree` and
  `uri_names_host` separately.

## STR-077 - Two things called `Trust`, and other names

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

- `tls::Trust` (public: whom a client trusts) and `tls::pki::Trust` (internal: rules for one check). With STR-062 and CON-045
  the second becomes `Rules`, which also absorbs `revocation::Rules`. That one has the same fields plus the time.
- `CrlStore::has`, `push` and `add` against `RootCertStore::admit`, `insert`, `merge` and `add_anchor`: one
  operation, two vocabularies.
- `pki::Collection` says nothing. It is a meter: `PoolMeter`.

## STR-078 - Tests of trust

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

- **`tests/abandoned_checks.rs`** has nothing to do with trust. It tests the limits of the thread crew in
  `stream/crew`. Its place is beside `tests/drivers.rs`.
- **`tests/pki.rs`** mixes five subjects: loopback certificates, PS256 and JWT assertions, RSA key generation checked
  by OpenSSL (both `straumr-crypto`), a differential test of path validation, and live surveys of public servers
  with their own SMTP client (`pki/visit.rs`). Only the differential and the mutation test are about PKI.
- **`tests/limbo.rs`** has over 800 lines that test the comparison harness itself. That is worth having, and would be
  clearer as a unit of its own beside the harness.
- **`pki/issuers.rs`** has about 500 lines of tests, and half of them are about the order and the budget of the
  search. They sit there because the issuer rule was the occasion. They belong to the search.
- **At least seven builders of a small PKI:** `Party` in `issuers.rs`, `Party` in `search/tests.rs`, `Pki` in
  `system/tests.rs`, another `Pki` in `revocation/ocsp_tests.rs`, `Ca` in `tls/tests`, `Graph` in `tests/pki.rs`,
  `Fixture` in `tests/limbo.rs`, plus the `build_*_chain` functions. As copies they are harmless. But each new test
  of a rule starts by choosing one, and none of them can express staples, CRLs, constraints and odd encodings
  together. One declarative builder would let most tests be tables.
- The tests of the built-in search and those of `verify_chosen` check the same rules on different inputs. With STR-073
  every rule could be run through both entry points from one table, and that would replace the "agree" tests.

## STR-079 - Work per handshake on platforms with many extra roots

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`with_extra_roots` admits up to 4096 roots. On Windows each handshake opens a new store and adds all of them. On
macOS each handshake makes a `SecCertificate` of every root that may issue and asks for its trust settings in up to
three domains: thousands of system calls for each connection. The Windows memory store with the extras, and the
macOS certificate objects, could be made once in `Machine::new`. Only the settings have to be read anew.

## STR-080 - The issuer rule is written for one curve

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`BoundIssuers::refuses`, `needs_exception` and the `Explain` phase exist for one curve. If the rule is ever to
cover another algorithm (RSA below some size, or everything classical), the enum `P256` has to be opened up. A
rule stated as "which keys may issue below this anchor" would make that data.

## STR-081 - Local groups and suites are carried as wire numbers

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

There are two types called `NamedGroup`: `codec::NamedGroup`, any `u16`, and `tls::NamedGroup`, the groups implemented here. The plan holds local ones. The engines turn them into wire ones with `groups::wire` and `wire12`, and everything behind that converts back:

- `ServerConfig.groups` and `ServerConfig12.groups` are wire lists made from `plan.groups`.
- `KeyExchange::select` (`codec/offer.rs`) finds one of ours, then needs `from_wire(..).ok_or(Internal(UnsupportedGroup))`. So does `after_retry`.
- `kex::tls13::exchange`, `Reserved::new` and `answer` take a wire group and can fail for it.
- `kex::tls13::server` receives a `ClientShare` with a local group, converts it to wire, and `answer` converts it back.
- `Curve::of` is `Option`, because its argument may be anything.
- `Observations.group` is a wire group. Every write to it is a group that was agreed on, so it is known here. `Engine::step` and `Connection::negotiated_group` convert it again.

`InternalFault::UnsupportedGroup` exists only for this.

`Material` in `crypto/kex/tls13.rs` goes further. It does not store its group. `Material::group()` searches `NamedGroup::ALL` for one with the same `Exchange`, and returns `Option`. Two groups with the same exchange would silently be taken for each other.

Suites have the same loop: `plan.cipher_suites` (local) → `wire_suites()` → `suites_for_tls12` (lookup, `id`, `params().suite`) → wire.

Proposal:

- Engines, configurations and key exchange take `tls::NamedGroup` and `Suite12`/`Suite13`.
- Give the wire type another name, such as `GroupCode`, and `SuiteCode` for the suite. They appear only in decoded peer messages.
- Selection compares a local value with a list of codes and returns the local value.
- `Material` stores its group.
- For TLS 1.2 a `Group12` that holds its `Curve` replaces `in_tls12` beside `Curve::of` (see CON-058).

Hostile tests that offer unknown numbers should write the wire message, and not go through the client's constructor.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

The compiled plan has typed `NamedGroup`s. `groups::wire`/`wire12` turn them into wire numbers for the
engine configurations. The engines then convert back with `from_wire` and call a miss
`InternalFault::UnsupportedGroup`: in `KeyExchange::select` and `after_retry` (`codec/offer.rs`),
`crypto/kex/tls13.rs`, `ServerConfig12::key_exchange`, and `Engine::step`, where the failure is found
after the handshake is otherwise complete. `Observations.group` is a wire group for the same reason,
so `Connection::negotiated_group` converts once more.

Keep the typed group in plans, engine configurations, shares and observations, and convert when
encoding and when matching a peer's list. The fault then has no source left.

## STR-082 - Three types for a version, and the open one is used where only the closed one is valid

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Version` (1.2 or 1.3), `Versions` (a set) and `ProtocolVersion` (any `u16`). Code that can only mean 1.2 or 1.3 takes `ProtocolVersion`:

- `select_alpn` in `conn/common.rs`: anything that is not 1.3 gets the 1.2 rule
- `SigningKey::supports_signing_version`: `_ => false`
- `SigningKey::preferences`, `SigningKey::sign`, `PreparedSigner::sign`
- `verify_signature`, `default_suites`, `Versions::each`, `Wanted::wants`
- `AlgorithmId::tls_scheme`: four arms for versions that never come

One flow uses both: `EngineIdentity::negotiate` takes `Version`, and the `sign` right after it takes `ProtocolVersion`. Use `Version` for all of it, and keep `ProtocolVersion` for the wire and the public API.

Related: `ClientHello.legacy_version` and `ParsedRecord.version` are `u16`, compared with `as_u16()` and literals. A `RecordVersion` with the rules as methods would hold the three that exist now (`opening_version`, `is_legal_record_version`, exactly 1.2).

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`version.rs` has `ProtocolVersion` (any wire value, including SSL 3.0 and unknown codes), `Version`
(`Tls12 | Tls13`) and `Versions` (a set). Decisions about a negotiated version mostly take the open
type: `find_by_tls_scheme`, `verify_signature`, `SigningKey::sign`, `preferences`,
`supports_signing_version`, `Identity::schemes`, `Identity::exclusion`, `select_alpn`,
`default_suites`, `SuiteParams::version`, `HandshakeInfo::version`. They need `_ => false` arms or
compare with one version and mean the other by "not equal". `EngineIdentity::negotiate` takes `Version`
while `sign`, called right after it with the same fact, takes `ProtocolVersion`.

Publicly, `ClientPolicy::versions(&[ProtocolVersion])` accepts `SSLv3` and reports it at `build`.

Proposal: make the closed type public as `TlsVersion`, use it everywhere behind the codec, and keep
`ProtocolVersion` for what a peer said. `ConfigError::IdentityNotPermitted { tls12, tls13 }` can become
a list of `(TlsVersion, IdentityExclusion)`.

## STR-083 - A transcript hash has the type of a secret

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Secret` in `crypto/schedule.rs` is, by its own comment, "a secret of the key schedule, or a transcript hash". So nothing stops a secret where a hash is meant, or the other way round:

- `certificate_verify_content(sender, digest: &Secret)` would sign over a secret.
- `TrafficSecret::finished_verify_data(transcript: &Secret)`
- `KeySchedule::handshake` and `KeySchedule::application`
- `tls_exporter(exporter_master_secret: &Secret, ...)` would export from a public hash.
- The exporter secret is a bare `Box<Secret>` in `Tail`, `Flown` and `Exporter::Tls13`.

In TLS 1.2 the arguments are slices: `extended_master_secret(hash, premaster: &[u8], session_hash: &[u8])` has two neighbours that can be swapped. The PRF functions take the master secret as `&[u8; 48]`, although `MasterSecret` exists.

Proposal: `TranscriptHash` (no wiping needed), `ExporterSecret`, `Premaster`, and `&MasterSecret` in `prf.rs`. `Transcript::current_hash` returns the first and nothing else makes one. A second step could mark what the hash covers (`Hash(CH..SH)`, `Hash(CH..server Finished)`), as each derivation is right for one point only.

## STR-084 - The record crypter decodes an alert to find out what it is sealing

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Records12::emit_alert` encodes an `Alert` to two bytes. `RecordCrypter12::check_write` (`crypto/aead12.rs`) then calls `Alert::decode(payload)` to see whether it is fatal or a `close_notify`, because only that may take the last slot under a GCM key. A policy of the record layer is thus recovered from bytes in the cipher layer.

Pass a typed permission, such as `Slot::Ordinary` or `Slot::Closing`, from `Records12`. The cipher then knows sequence numbers and nothing about alerts.

## STR-085 - Bare pairs and bools of the TLS engines

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- `ConnectionCore::record_size_limits() -> (Option<RecordSizeLimit>, Option<RecordSizeLimit>)` is (peer, ours). `conn/server.rs` reads `.0`, and `record_size_limit_negotiated` reads `.1`. The two mean opposite directions. `client12` has the same pair as a local tuple. Make it `RecordLimits { send, receive }` and use it in both record layers. `Records12` has the two as open `pub(super)` fields that engines assign.
- `ClientState12::Certificate(Box<Running12>, bool)`: whether a status was promised.
- `Inbound { handshake: bool, complete: bool }`, and `complete: bool` through `process_record`, `dispatch_inner`, `receive_alert`, `alerts` and `ReceiveBudget::alert`.
- `KeyUpdate.request_update` and `emit_key_update(request_peer_update: bool)`. An enum with the two names from the RFC reads itself.
- `choose_suite(..., client_order: bool)`.
- `start_flight(..., retried: bool, ...)`, see CON-059.
- `certificate_list(body, format, role)`: `CertificateFormat::Tls13Client` already implies the role, so the arguments can contradict each other.

## STR-086 - Record size limits: ours and the peer's are one type

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`RecordSizeLimit` is both the limit we announce and the one the peer announces. They bound opposite
directions and lie side by side: `Records12::{peer_record_size_limit, inbound_record_size_limit}`, the
tuple returned by `ConnectionCore::record_size_limits`, and the tuple `(peer, ours)` in the TLS 1.2
client. Swapping them compiles. `send_cap` is only right for the peer's and `accepts_inbound` only for
ours, and both are on the one type. Parsing a peer's limit also builds a `ConfigError` and throws it
away. Two newtypes over one range check settle it.

## STR-087 - Other primitives of the TLS engines

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- **Message kinds.** `Received::kind()` is a `u8` compared with `hs_type::*`, beside `Received::name()`, which is a `HandshakeMessage`. Both are used for dispatch.
- **Client certificate types.** `Request12.certificate_types`, `CertificateRequest12.cert_types` and `SigKind::certificate_type()` are `u8`.
- **Protocol names.** `AlpnName` exists and only the server's answer uses it. `check_alpn` returns `Vec<u8>`, offers are `Vec<Vec<u8>>`, and `Observations.alpn` is `Vec<u8>`.
- **Randoms.** `Random` is an alias for `[u8; 32]`, for both sides. `prf::Randoms` guards the pair in one place. `log_handshake_secrets(random, ...)` and `Hello12` do not have that. `ClientRandom` and `ServerRandom` would.
- **Certificate chains.** `CertificateList::encode` takes `&[Vec<u8>]` though `CertChain` is there.

## STR-088 - Five names for a role

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`crypto::Sender`, `record13::Role`, `record12::FirstFlight`, `Side::IS_CLIENT` and `straumr_diagnostics::TlsRole`, with `CertificateFormat` and `config::PeerRole` as mixtures. One `Role` with `peer()` would carry most of them. `PeerEvidence::FINISHED12` and the `TlsRole` arguments in `conn/peer/` then follow from it.

## STR-089 - One opening stage for each role

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

**Server.** Use `ServerOpening` for every server, whatever versions it speaks. It ends with a decoded hello, a version and the buffers, or an error. Then these go:

- `ReadEpoch::AwaitingHello` and `FirstFlight::Client`
- the two constructors `awaiting` and `opened`, and the `Option<Box<DecodedHello>>` in both `ClientHello` states
- most of CON-053

It has to be told which versions are served, so that the milder alert rule of a single version stays if that is wanted.

**Client.** A client for both versions starts a TLS 1.3 engine, keeps every byte, and replays them into a TLS 1.2 engine if that is what the server picks. That needs `Side::Handoff`, `Phase::HandedOff`, `Progress::HandOff`, `take_handoff`, `SentHello`, `Unversioned` inside of `ConnectionCore`, `committed_to_tls13`, `MAX_HS_PEEK`, and the special case for a goodbye.

The first message of the server is plaintext in both versions. A `ClientOpening` can send the hello, read as far as the end of that message, and make the one engine that goes on, with its `RecordBuffers`, as the server does. `Side::Handoff` is `Infallible` for three of four engines today, which shows that it is not a fact about engines.

The opening should also own its alerts and its goodbye. `connection/select.rs` then has no protocol in it, and `ServerSelector` no longer frames records.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`ServerOpening` (`conn/opening.rs`) already does the right thing: it reads the plaintext records up to
the hello, keeps the decoded hello, and hands both to an engine that goes on from there. Only
`ServerSelector` uses that. The public way to choose a configuration by SNI or ALPN is
`peek_client_hello` or `ClientHelloPeeker`: decode the hello, give out two fields, and have the caller
keep up to 407 KiB of wire bytes to feed them to a `Connection` that decodes them again. No other crate
in the workspace uses either, and `straumr_server::tls::Acceptor` can serve one identity only.

Proposal:

```rust
let mut opening = Opening::new();
match opening.feed(bytes)? {
    Opened::More => ...,
    Opened::Hello(hello) => {            // borrows the decoded offer
        let config = choose(hello.server_name(), hello.alpn(), hello.signature_schemes());
        let conn = hello.accept(&config)?;   // no second decode, nothing to replay
    }
}
```

`Connection::server(&config)` is then an opening with the choice made in advance. The peeker, the 407
KiB rule and its arithmetic in `limits.rs`, and `ServerSelector` go. The hello can show versions, groups
and schemes, which choosing between an RSA and an ECDSA identity needs and `ClientHelloInfo` does not
have. straumr-server gets a place for selection by name.

`select.rs` belongs in `conn/` either way. It decides versions, bounds replay, classifies alerts and
writes records. The facade should not.

## STR-090 - The state of the record layer is split from the epoch it belongs to

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`ConnectionCore.traffic: Option<UpdateState>` is `Some` exactly when `read` is `ReadEpoch::Application`. Both are set in `install_application`. Because the type does not say so, `InternalFault::MissingTrafficSecrets` and `MissingApplicationEpoch` exist, and `ok_or(InappropriateState)` stands in every method around updates.

Put the receiving half (`consecutive`, `received`) into `ReadEpoch::Application` and the sending half (`sent`, `asked`, `reply_pending`, `replies_wait`) into the write side. The server enters its application write epoch before the read epoch and may send no update until then, so the write epoch needs a state for that.

The transitions are also uneven. `finish_write` and `install_handshake_read` check where they come from. `set_write` replaces any epoch. `hello_received` and `skip_rejected_early_data` do nothing in the wrong epoch and do not say so.

## STR-091 - The layers of TLS point both ways

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- `codec` depends on configuration and policy: `extension.rs` uses `plan::Advice`, `config::AlpnName` and `ConfigError`. `alpn_names`, `alpn_offer`, `check_staples` and `check_status` are validation of a configuration, and only happen to know lengths of the wire.
- `codec` depends on `crypto`: `Finished::decode_tls12` uses `prf::VerifyData`, and `handshake12::signed_message` uses `prf::Randoms`.
- `crypto` depends on `codec`: `kex/tls13.rs` builds and stores the `key_share` extension.
- `crypto` depends on `opts`, `policy` and `x509`: `PreparedSigner` holds an `EngineIdentity`, and its choice of mode comes from `policy::Source13`.
- `limits` uses `crypto::AEAD_TAG_LEN`, and `crypto` uses `limits`.
- `signature_registry` takes `SignatureScheme` from `tls::codec`, and a test in `codec/primitives.rs` looks into `signature_registry`.

A direction that holds:

1. **Identifiers**: `SignatureScheme`, `ExtensionType`, group and suite codes, versions, alerts, `Role`. Depends on nothing.
2. **`codec`**: bytes to typed messages and back. No `ConfigError`, no policy.
3. **`crypto`**: key schedule, PRF, sealing, key exchange over raw shares. No extensions, no identities.
4. **`conn`**: the engines, and the signing of a handshake with an identity.

`crypto/sign.rs` splits along this line: the content of a `CertificateVerify` and its verification stay near the registry, `PreparedSigner` goes to `conn` or `identity`, and the methods on `SigningKey` go beside `SigningKey`.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

- **Codec to configuration.** `codec/extension.rs` returns `ConfigError` from `alpn_names`,
  `alpn_offer`, `check_staples` and `check_status`, and takes `config::AlpnName` and `plan::Advice`.
  The codec should give sizes or its own overflow error.
- **`shown.rs` and `limits/sizes.rs` to configuration**, for one variant each (STR-097).
- **`signature_registry` to `tls`.** It uses `tls::ProtocolVersion` and re-exports
  `tls::codec::SignatureScheme`, while `tls` is built on the registry. `SignatureScheme` belongs in the
  registry, and the version it needs is the closed one (STR-082).
- **`x509` to `tls`.** `x509/ocsp/verify.rs` takes `tls::pki::profile::CaRole`, and `x509/signed.rs` a
  default from `tls::pki::limits`. `CaRole` is a fact about certificates and belongs in `x509`. After
  these moves the order is `x509` and registry, then `pki`, then `tls`, and `pki` can move out of `tls`.
- **Evidence in `config/`.** `CertificateVerifier`, `PeerCertificates`, `CertificateVerification` and
  `PeerRole` are in `config/evidence.rs`. They are made by handshakes and judged by `pki`, and
  configuration only holds a trait object. They belong with `trust.rs` and `refusal.rs`.

## STR-092 - Files of the TLS engines with several jobs

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- `codec/extension.rs`: builders and parsers for a dozen extensions, the rule for placement, validation of the configuration, two parsers for a record limit by role, and PSK checks. Split by message or by extension once CON-055 is done.
- `conn/engine.rs`: the record layer trait, the acceptance of messages, observations and the engine. `Input`/`Received` are a module of their own.
- `RecordLayer` has some twenty methods, and `Observed`/`SessionEngine` in `connection/engine.rs` repeat most of them one level up. A close state returned as one value (`sent`, `received`, `mutual`) replaces three methods in each. `reply_required` now passes through five layers to say one thing about TLS 1.2.
- `conn/common.rs` holds SNI, ALPN and `ServerSetup`, which have nothing in common.
- `tests/pair.rs` is the loopback, and ends with a builder for a HelloRetryRequest.

## STR-093 - Tests change the production types of TLS, and follow the entry point

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

**Layout.** `conn/tests/` and `tests/` both have `alerts`, `authentication`, `client_auth`, `exporters`, `key_update`, `negotiation`, `options`, `records`, `retry`, `signing` and `versions`. The difference is whether a test begins with an `Engine` or a `Connection`. More of the same behaviour is in the four `conn/*/tests.rs`, `connection/opening_tests.rs` (whose fixtures `codec/hello_tests.rs` borrows) and `codec/hello_tests.rs`, which mostly tests servers. `tests/` hangs under `connection` by a `#[path]`. Whoever changes a rule has to look in all of them.

**A second decision about signing.** `EngineIdentity::from_key` (test only) decides what an identity can sign with through `LeafRsaForm`, `leaf_rsa_form`, `leaf_permits` and `SigningKey::schemes`. Production goes through `Identity::schemes`, `find_by_tls_scheme` and `SignaturePolicy::permits`. Every engine test that uses `ServerConfig::with_rsa` and its like runs on the copy. `crypto/sign/tests.rs` tests the copy at length, and that says nothing about what ships.

**Types that change under `cfg(test)`:**

- `EngineIdentity.leaf` is an `Option`, and `check_own_signature` returns `Ok(())` when it is `None`. `from_key` always sets `None`. So the engine tests under `conn/` skip the check of a wrong external signature. Tests over `Connection` do cover it (`connection/signer_tests.rs`, `tests/profiles/mldsa.rs`).
- `EngineIdentity::negotiate` can ignore the offer (`insists`).
- `ServerCertificates::for_reporting` keeps the CRL that production drops.
- `ClientConfig`, `ClientConfig12`, `Server12`, `Server13`, `Client13`, `ServerConfig` and both crypters have extra fields. Three of these change what is negotiated: `force_no_ems`, `test_wire_record_limit`, `test_signature_algorithms`.

**Proposal.**

- One suite by behaviour, over `Connection` and real configurations, with the version as a parameter.
- Hostile and odd peers are written as wire bytes, or by a scripted peer that owns its keys. `tests/profiles.rs` does this for TLS 1.2, where it rewrites flights, and `kex::forged` does it for shares at a single point. The same idea replaces the switches inside of the engines.
- Unit tests stay for the codec, the key schedule, the record layers and the reassembly, which have interfaces of their own.
- `LeafRsaForm` and all that hangs on it is deleted.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

Outside of test files, `cfg(test)` occurs in `conn/server.rs` 25 times, `conn/client.rs` 16, `opts.rs`
14, `identity.rs` 13, `conn/server12.rs` 13 and `config.rs` 12. That includes ordinary test modules and
imports, but much of it is hooks. The harmful ones change types and control flow of security code:

- `EngineIdentity::leaf` is `AnyPublicKey`, or `Option<AnyPublicKey>` under test, and
  `Identity::leaf_key` returns `&AnyPublicKey` or `Option<&AnyPublicKey>`. `check_own_signature`, which
  keeps a faulty signature from going out, has an early `Ok` under test that the shipped crate does not
  have. The library that the unit tests link is not the one that ships.
- `insists`, in `Identity` and `EngineIdentity`, bypasses scheme negotiation and the check of issuers.
- `unchecked_staples` and `chain_ocsp_responses` in `ServerSettings`; `test_wire_record_limit`,
  `test_signature_algorithms` and `force_no_ems` in the engines.

They all serve one need: a peer that misbehaves. Build that peer in the tests, from the codec, the
transcript and the key schedule, or as a hook on outgoing messages (`pair::run_watched` already sees
flights, but encrypted ones). A `HostilePeer` that owns its messages replaces every hook above, and
production has one shape.

- `tls/tests/` is not the test module of `tls`. It is mounted from `connection/mod.rs` with
  `#[path = "../tests/mod.rs"]`. `tls/tests/pair.rs` is mounted apart from it, by `tls/mod.rs`, and
  `tests/configs.rs` mounts `../config/identity_tests.rs`. Three `#[path]` attributes, and where a file
  lies says nothing about what it can see.
- `conn/tests/` and `tests/` have nine files of the same names: `alerts`, `authentication`,
  `client_auth`, `exporters`, `key_update`, `negotiation`, `retry`, `signing`, `versions`; also
  `records` and `options`. The split follows the wrapper (`Engine` or `Connection`), not the behaviour,
  and several subjects are in both: closure alerts, ALPN, exporters, external signing, suite
  restriction. With one compiled form (STR-100) and a hostile peer (this entry) most engine tests can go through
  `Connection`.
- `configs.rs` (1023 lines) covers building, ALPN negotiation, offer refusal and the lifetime of keys.
- `tests/mod.rs` builds the same self-signed P-256 leaf in five functions, beside `options.rs` with
  another set of fixtures, and `conn/tests/mod.rs` with a third.
- `between(low, high)` on policies is a test-only method for which `versions(&[..])` exists.

## STR-094 - How an identity signs

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`Identity` (`identity.rs`) holds `key: Arc<SigningKey>` and `signer: Option<Arc<dyn
HandshakeSigner>>`. The three real modes are combinations of the two:

| mode | `key` | `signer` |
|---|---|---|
| in this process | `Rsa`/`Ecdsa`/`MlDsa` | `None` |
| signer plugin | `External { schemes }` | `Some` |
| by hand | `External { schemes }` | `None` |

The fourth combination, a local key with a signer, is representable. `External` is a "signing key"
without a key, so every consumer has to work out the mode again:

- `Identity::is_external` and `Identity::check_automatic`
- `Source13::of` (`policy.rs`), then `SigningMode` in `PreparedSigner::reserve` (`crypto/sign.rs`),
  which falls back to `Source13::of` again if there is no TLS 1.3 capability
- `matches!(config.identity.key(), SigningKey::External { .. })` in `on_client_hello`
  (`conn/server.rs`), which does not use the `Source13` that was compiled for it
- `SigningKey::supports_signing_version` and `SigningKey::sign`, which returns `UnsupportedKeyType`
  for `External` and `InappropriateState` if a seeded key gets no randomness
- `SigningKey::public_key`, which is `Option` for this case alone
- `LocalSigner::new`, which has `ConfigError::LocalKeyRequired` for this case alone
- `Connection::drive_signer`, where a missing signer means signing by hand

Consequences:

- `ConfigError::ManualSigner`, `check_automatic_signing` (twice) and `Error::ManualSignatureRequired`
  exist so that a driver can find out late that nobody will sign. `TlsPolicy::client`
  (straumr-http) and `prepare` (straumr-server) both have to remember to ask. `TlsStream::new` does
  not ask, and fails in the middle of a handshake.
- Wrapping a local key in `LocalSigner` turns TLS 1.2 off, because it becomes `External`. That is
  documented, but it follows from the encoding: `is_local()` says that the signer never suspends, and
  nothing in the engine uses that.
- **The same failure gets two alerts.** An RSA or ML-DSA failure of a key held directly is
  `Error::RsaSigning`/`MlDsaSigning`, sent as `handshake_failure`. Through `LocalSigner` it is
  `SignerFailed`, sent as `internal_error`. `Error::OwnSignatureInvalid` is `internal_error` in both.

Proposal:

```rust
enum Signing {
    Local(LocalKey),                                  // Rsa | Ecdsa | MlDsa, always has a public key
    Device(Arc<dyn HandshakeSigner>, UsableSchemes),
    Manual(UsableSchemes),
}
```

`LocalKey` replaces the public `SigningKey` and has no external variant. `LocalSigner` and
`LocalKeyRequired` can go: `drive` already handles local keys. Compile the mode and the schemes into
one `Capability` per version. `Identity::exclusion` then becomes the error side of the function that
computes the capability, and no longer a second pass that explains an empty list. For signing by hand,
either make it a separate entry point (`Connection::client_manual`), or have `Connection` carry the
mode so that `TlsStream` constructors take only connections that sign for themselves.

## STR-095 - The server name belongs to a connection

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`opts.rs` says "The server name belongs to individual connections", and the engines take it that way.
The public API puts `Option<ReferenceName>` in `ClientConfig` and `pending_name: Option<String>` in
the builder. What that costs:

- A configuration that verifies can be built without a name and cannot be used.
  `Error::MissingServerName` is raised in five places: `Connection::client`,
  `Platform::verify` (`trust.rs`), `PeerCertificates::verify_with` (`config/evidence.rs`),
  `server_verdict` (`conn/peer/evaluate.rs`) and `Machine::verify` (`system/machine.rs`). All but the
  first are for a case that the first has excluded, or for unchecked trust.
- `TlsPolicy::custom` in straumr-http has to compare `config.server_name()` with the name it dials, and
  has the public error `WrongServerName` for a mismatch.
- The ureq connector documents that the name in the configuration "is replaced".
- The builder needs a second, unparsed name and a rule for which one wins.

Proposal: `Connection::client(&config, peer)` where `peer` is a `ReferenceName`. For unchecked trust
offer a separate constructor, or `ServerPeer::{Named(ReferenceName), Unnamed}`, where `Unnamed` is
refused in that one place. Remove `server_name`, `reference_name`, `with_server_name`,
`MissingServerName` and `WrongServerName`.

## STR-096 - The TLS `Error` does not say whether the connection survived

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

One `Error` is returned by `client`, `drive`, `feed`, `send`, `close`, `provide_signature`,
`request_key_update`, `tls_exporter` and `verify_with`. It mixes:

- terminal failures (`Protocol`, `Certificate`, `BadRecordMac`, ...)
- an end brought by the peer (`AlertReceived`, `OfferRefused`)
- retryable or harmless refusals: `OutputBufferFull`, `ManualSignatureRequired`, `Exporter`,
  `InappropriateState`
- `Limit`, which is **either**: `WriteKeyRecords` from `send` leaves the connection usable ("a smaller
  write ... can still fit"), while every inbound limit ends it
- errors that belong to the stream driver: `Truncated`, `OutputQueued`, `Limit(QuietBytes)`

A caller cannot branch on that without reading the documentation of each variant. The crate feels it
too:

- `Error::alert` has to be total, so it gives alerts to things that are never sent:
  `Exporter(_) => illegal_parameter`, `QuietBytes => internal_error` ("No alert is sent" in its own
  documentation), `OutputBufferFull`, `AlertReceived`.
- The private `StreamStop { error, send: bool }` carries what `Error` cannot, and the public methods
  drop it.
- "Is this failure answered with an alert" is decided in `StreamStop::answers`, in the `Fatal` arm of
  `Engine::drain`, and by `matches!(error, Error::AlertReceived(_))` in `ServerSelector::feed`.

Proposal: `Failure` (terminal, with `alert()` and `class()`) for what ends a connection, and errors per
operation for the rest: `SendError::{NotOpen, OutputFull, KeySpent { records }, Failed(Failure)}`,
`ExporterFault` directly, `SignatureError`. `drive` returns signing by hand as a `Step`, as it does for
a device, and not as an error. `StreamStop` becomes `enum Ending { Tell(Failure), Abandon(Failure) }`.

`Connection::send` and `request_key_update` also go through `session.live_mut()` and not through
`Session::advance`. An `Internal` failure while sealing is therefore returned, latched in the output,
and leaves the session live with its secrets, where the same failure from `close` ends it. The split
above forces that to be decided.

## STR-097 - `ConfigError` stands for every local refusal

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

It has more than thirty variants and is the error of functions that can fail in one way:
`RecordSizeLimit::new`, `CertificateMessageLimit::new`, `Trust::roots`, `ClientAuth::new`,
`LocalSigner::new`, `check_automatic_signing`, `with_alpn`. It includes `ConnectorIdentity` and
`ConnectorAlpn`, which only the optional `ureq` connector raises.

The identity part has three vocabularies:

1. `ConfigError::Identity*`
2. `IdentityProblem`, returned by `Identity::from_signing_key`. It wraps `ConfigError` and states the
   index twice, in `Certificate { index, cause: IdentityCertificate { index, .. } }`. It is public and
   returned as an error, but implements neither `Display` nor `Error`, and is not `non_exhaustive`.
   `Identity::with_signer` has no counterpart that returns it.
3. `IdentityField`/`IdentityError` in `straumr-server/src/tls.rs`, which maps `IdentityProblem` again

Proposal: an `IdentityError { part, reason }` owned by `identity.rs` and used by all constructors and
by straumr-server unchanged, a `StapleError`, small errors for the limits, a `ConnectorError` in
`connector.rs`, and a `ConfigError` with only what `build` can find.

## STR-098 - ALPN protocols and server names travel as text and bytes

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

- ALPN names are `Vec<Vec<u8>>` everywhere in public. `AlpnName` and `AlpnList` are internal and only
  for servers; a client keeps unchecked bytes until `build`. straumr-server and straumr-http each have
  a `Protocol` enum with its own `alpn()` mapping. A public `AlpnProtocol` with checked length and the
  constants `H2` and `HTTP_11` moves `ConfigError::AlpnName` to the constructor and removes the byte
  comparisons.
- `ClientHelloInfo::server_name` is `Option<String>`, `Connection::peer_server_name` an `Option<&str>`,
  and `Info::server_name` in straumr-server copies it. It is raw peer text, not normalised, in the same
  shape as a checked name, although `DnsName` exists and `Info` tells users to compare it with `Host`.
  Return a type that keeps the raw text and offers `as_dns_name() -> Result<DnsName, _>`.

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`TlsPolicy::client(&str, &[&[u8]])` and the factory type `Fn(&str, &[&[u8]])` take what `OriginHost` and `Protocol` already know as types. The name is parsed into a `ReferenceName` on every connection, although `OriginHost::from_url` could hold one. The offer goes `Protocol` to `&[u8]`, is checked for a subset, and comes back through `Protocol::negotiated`. `ReferenceName` is public in `straumr-tls`, and `AlpnList`/`AlpnOffer` exist there but are private. Taking `&ReferenceName` and a public offer type removes a parse and a class of swapped or misspelt arguments.

## STR-099 - Smaller axes of the TLS surface

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

- `ClientAuth::new(roots, required: bool)`, `require_extended_master_secret(bool)` and `Common::check
  (private: bool)` take bare booleans. The first is a security choice at a call site that reads
  `new(roots, true)`.
- `ConfigError::Http2Baseline { missing_p256: bool, missing_suite: bool }` permits "nothing is
  missing", and prints "missing true".
- Messages for operators print `Debug` of internal names: `NotInProfile` prints `X25519MlKem768` where
  `NamedGroup::name` has the IANA name, `IdentityNotPermitted` prints `SigningMode`, and the long form
  of `OfferRefused` prints certificate schemes as numbers inside `SignatureScheme(..)` beside handshake
  schemes with their names. `IdentityExclusion` and `NamedGroup` need `Display`.
- `Negotiated` is the name of what the two sides do **not** have in common. `Mismatch` would match
  `TlsMismatch` in the diagnostics, and frees the name for what was negotiated (CON-061).
- `UnknownCode` is public in a private module and not re-exported, so it can be met in a match and not
  named.

## STR-100 - A configuration passes through five shapes in five files

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

For a client: `ClientSettings` and `Common` (`config.rs`) → `Requested`, `Resolved`, `Capability` and
`SigningSchemes` (`policy.rs`) → `Offer::new` (`plan.rs`) → `ClientEngines` (`config/compile.rs`) →
`ClientCommon`, `EngineCommon` and `EngineIdentity` (`opts.rs`) → `conn::ClientConfig` and
`conn::ClientConfig12`. The last two are both `{ common, plan }` and differ only in a test hook.
`EngineCommon` copies six fields of `Common` one by one, and "Exhaustive, so that no setting is
forgotten" appears three times to guard that copying.

Signs that the cuts are not at the seams:

- `policy.rs` imports `plan::{ServerPlan, Wanted}` and `plan.rs` imports `policy::Offer`. The type
  `Offer` is defined in one and constructed in the other.
- `Resolved`, `Capability`, `Source13` and `SigningSchemes` in `policy.rs` are results, not policy.
- `opts.rs` is described as inputs of engines, and holds negotiation of our own signature
  (`negotiate`), its check (`check_own_signature`) and the TLS 1.2 rule for disclosing a chain
  (`chain_is_listed`).
- `ClientConfig` keeps `settings` and `engines`, and its accessors read some facts from one and some
  from the other: `entropy_source` from the engines, `requires_extended_master_secret` from the
  settings. The connector and tests reach through both.
- There are two `ClientConfig` and two `ServerConfig` types, and `conn` code has to qualify them.
- `ClientConfigBuilder` has `check`; `ServerConfigBuilder` does not.

Proposal: three modules.

- `policy`: profile, narrowing, `PolicySetting`. No wire, no identity.
- `compiled`: a pure function `(policy, identity, trust, limits) -> CompiledClient | CompiledServer`.
  It owns `Offer`, `ServerPlan`, capabilities and requests, with one sub-plan per version:
  `tls12: Option<Plan12>, tls13: Option<Plan13>`, at least one present. Engines take
  `Arc<CompiledClient>` directly. `EngineCommon`, `ClientCommon`, `ServerCommon`, `ClientEngines`,
  `ServerEngines`, `ServerEngine` and the four `conn` configurations go. `supports_tls13` becomes
  `tls13.is_some()`.
- `config`: the public builder. It keeps the request and one `Arc` of what was compiled.

ALPN and name stay outside the compiled part and go with a connection. The server already does that for
ALPN. The client's rule about `h2` needs only a flag from the compiled plan.

## STR-101 - `limits.rs` does four jobs

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

It holds sizes of the wire format (`RECORD_HEADER_LEN`, `SESSION_ID_BYTES`, `MAX_PLAINTEXT_FRAGMENT`),
bounds on peers, bounds on our own configuration (`MAX_OWN_*`, `MAX_ALPN_BYTES`), and tuning of the
stream drivers and the key log (`scheduling`, `KEY_LOG_*`). `scheduling` is used by `stream/` only and
half of it is compiled only with its features. Its test reads a file of `stream/`. Keeping related
bounds together so that they can be checked at compile time is worth it for the second group. The first
belongs in the codec, `scheduling` in `stream/`, and the key log's two numbers in `keylog`. The few
assertions that relate a driver's budget to an engine's bound can live in `stream/`, which depends on
both.

## STR-102 - `keylog.rs` has three parts

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

The trait and record views, the writer that batches and bounds, and the opening of private files on
Unix and Windows. The last has nothing to do with TLS and is most of the code. Use `keylog/{mod, writer,
file, file_unix, file_windows}`.

## STR-103 - "May go on" and "what for" are read from error kinds

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

Inside, `Stop::Later(halt)` and `Stop::Failed(error)` say exactly whether a call can be made again.
`settle` in `stream/blocking.rs` erases that. Outside, it is rebuilt from `WouldBlock`, `TimedOut`,
`is_deferred` and `output_owed()`, whose own documentation says it can mislead over nested TLS.

- `Channel::at_once` in `straumr-server/src/tls/stream.rs` turns `WouldBlock` back into
  `(Option<T>, bool)`, where the bool means "for want of room". The bool then becomes poll flags.
- `Channel::read_at_once` calls `read_past_output`, flushes, and reads again, and matches kinds three
  times to work out which of two facts to report.
- `Channel::finish`, `finish_at_once` and `try_read` each decide again that `WouldBlock` means later.
  `finish` knows only `WouldBlock`; `finish_at_once` also knows `is_deferred`. A deferred close
  through `finish` goes to `end_socket`, which shuts the socket. I could not show that a deferral can
  reach that `Wire`, which does its own waiting, but the two answers differ and nothing keeps them safe.
- `connector/bridge.rs`: `Wire::read` re-encodes a ureq timeout as kind `TimedOut` so that TLS takes it for
  resumable, `Wire::write` applies `lasting` so that it does not, and `reported` decodes both.

**Move.** Expose the typed outcome next to the `Read`/`Write` impls:

```rust
enum Attempt<T> { Done(T), Later { needs: Needs, said: io::Error } }  // Needs::{Input, Room, Both, Retry}
fn try_read(&mut self, buf) -> Result<Attempt<Read>, StreamError>;     // Read::{Data(NonZeroUsize), End}
```

`Read` and `Write` become the lossy projections. The server's bool and `probe`/`restless` flags shrink,
since "nothing may wait" becomes a parameter of the call. This also removes in-band meaning in
`read_plain`, which today says "0 without a call of `put` is the end".

If the driver core is rewritten anyway, go one step further. `Port` has twelve items, and several are
no-ops in one of its two implementations (`no_room`, `may_wait`, `turn`, `news_of_loss`, `last_words`), with
`P::BLOCKS` tested in `read_plain` and `exchange`. This is a sans-IO core written inside out. A pump that
emits operations (`Write(&[u8])`, `Flush`, `Read(max)`, `CloseTransport`, `Deliver`, `End`, `Fail`) and takes
typed results would make the rules a testable state machine, leave the drivers thin, and let the ureq
bridge and the server's channel drive it directly. The payoff is real, but the ordering subtleties in
`read_plain` are well tested today and must be carried over one by one. Do CON-068, this entry (the types) and STR-105 first.

## STR-104 - No key update on asynchronous streams

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`request_key_update` is in `impl<S: Read + Write> TlsStream<S>` (`stream/blocking.rs`). There is no tokio or
futures-io form, and `connection()` gives only `&Connection`. An application with a long-lived async
stream cannot rekey on its own policy without taking the stream apart. `submit` is already generic
over `Port`, so a `poll_request_key_update` on the writer's side needs only `attend`.

Similarly blocking-only: a caller-supplied wait for the signer (see 12).

## STR-105 - State of the directions of a TLS stream

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`TlsStream` holds `input: Latch`, `output: Latch`, `goodbye`, `read_phase`, `ending` and `flush_owed`.
The product allows states that cannot occur, such as `ReadPhase::Answering` with `Goodbye::Unsaid`, or
`Ending::Closed` with an unsaid goodbye. `state.rs` derives `read_status`, `write_status`, `Status` (with
bools `received` and `sent`), `writes_open`, `lost_output` and `output_owed` from subsets of them, and
`Status::forget` decides from those when secrets go. That last one is a security decision and rests on
five fields being in step.

`Goodbye::Said` also mirrors `Connection::said_goodbye()`. `say_goodbye` sets it after
`conn.close()` returns `Ok`, and `close` returns `Ok` without queueing anything on a dead session. I found
no reachable case, because a TLS failure latches the output first. The copy is still unnecessary.

**Move.** One type for each direction:

```rust
enum Input  { Open, Ended { answer: Answer }, Failed(Failure) }
enum Output { Open, Finishing, Said, TransportClosing, TransportUnsure, Closed, Failed { why: Failure, after_goodbye: bool } }
```

Then `forget` is a match over the pair, "a goodbye that was not delivered is no loss" is a variant, and the
`Ending` state is no longer kept in `asynchronous/wake.rs`, a file about wakers.

State and behaviour are also separated by file: the struct with fourteen or so fields is in `stream.rs`,
and `drive.rs`, `state.rs`, `blocking.rs`, `asynchronous.rs`, `handshake.rs` and `wake.rs` all reach into
them through `use super::*`. There is no boundary to violate. Group the transport-independent part
(session, plaintext, wire queue, directions, quiet budget, search) into one private-field struct, with
`TlsStream<S> { io, core, waiters }`.

**`QuietBudget::room`** is at least 1 at the limit, to tell excess from the end. That is subtle, commented and
tested. I note it only because a rewrite would lose it easily.

## STR-106 - Each read of a TLS stream zeroes a whole buffer

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

**A cost for each read.** `receive` in `stream/drive.rs` zeroes a stack buffer of `DRIVER_READ_CHUNK`, some 16.6
KiB, for every read of an open stream, and the engine copies what came into `RecordBuffers::inbuf`. A read
of a few bytes pays the whole fill. Reading straight into spare room of the engine (`conn.read_room(max)`,
then `commit(n)`) saves both. It also lets `Accepted` and `QuietBudget` be part of that commit. Worth a
measurement with small records first.

## STR-107 - The ureq connector is an HTTP client's adapter in the TLS crate

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

**Crate.** `connector.rs`, `connector/bridge.rs` and `connector/failure.rs` are an adapter for an HTTP client.
They pull ureq, SOCKS and proxy behaviour into the TLS crate, and depend on `ureq::unversioned`, which by its
name promises no stability. A new ureq release can so force a new release of the TLS crate for everybody.
Apart from this crate only two tests of `straumr-family-tests` use it (`family.rs`, `proxy_variables.rs`). It should be its own crate (`straumr-ureq`). Of the private API it
needs only: whether a configuration has an identity, what `ServerAuth` says for `Debug`,
`with_server_name`, and "may this stream be reused". The last is useful to every pool and is now hidden
behind `cfg(feature = "ureq")` from `RecordBuffers::input_drained` up to `TlsStream::reusable_client`. Make it
public as `is_quiescent()`.

**Whether a request needs TLS** is decided by `destination()` from the URI and by ureq's
`ConnectionDetails::needs_tls`. The comment says "keep this in step", and `ureq_destination_matches_the_transport`
checks three URLs. The resolver sees only a URI, so one use has to stay. `Connector::connect` and `Dialler`
have the details and can use ureq's answer, with an explicit error if the two differ. Now a difference in
one direction would pass a connection on without TLS.

**Role by pointer.** `NamedHosts::role` finds out whether a connection is to the proxy by comparing the address
of the resolver (`core::ptr::addr_eq`). `NamedHosts` also stores a `UreqRole`, and `resolve` uses that. So one
type has two answers about its role, and calling `role` on the origin's instance would return `Proxy`. If
ureq ever wraps or clones the resolver, every proxy failure silently becomes the origin's. If ureq offers no
place to carry the role, keep the trick in one named type, `ProxyMarker`, that has nothing but `is_marked`.

**Stage and failure.** `Marked { role, stage, failure }` allows a `ZeroBuffer` at stage `Dial`.
`From<Failure> for ureq::Error` contains a table from failure to stage, and the call sites give the stage
again. That conversion is used only by tests as far as I can find. Only `Failure::Stream` needs a stage.
Make it `Stream { during: Handshake | Read | Write | Flush, error }`, derive the others, and remove the `From`.

**Smaller.** `check_buffers` is called in `agent`, `Dialler` and `TlsConnector`; one `CheckedConfig` would do.
`Secure` wraps the stream in a `Lock` that nobody locks, only to be `Sync`; requiring `Sync` of `SignOp`, or an
`Exclusive<T>` type in `straumr-base`, says what is meant and ends the two "unranked" exceptions that
`locks.rs` has to mention. `UreqReport.depth: usize` counts marks, and callers cannot tell from it which
layer is which. A list of layers would.

**`Transfer::Read` for the ureq bridge:** `Wire::write` in `bridge.rs` can return 0 if ureq's output buffer is
empty, which TLS then reports as `WriteZero`. `check_buffers` rules that out for ureq's configuration, not for
a custom transport below, as the documentation of `agent` says. A typed failure here would be clearer.

## STR-108 - Module layout of the TLS streams

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

- **`crew.rs`, `crew/workers.rs`, `reactorless.rs`** are a general facility: run a blocking job on a thread,
  await it from any executor, contain panics, carry diagnostics. `straumr-http/src/offload.rs` has the same
  (`run`, `channel`, `Place`, lost-sender handling), and `straumr-proxy/src/work/aside.rs` a third form. Their
  admission policies differ for stated reasons: refuse, queue in order, or refuse with a deadline. The
  cell with one result and one waker need not differ, and "the worker was lost" is already reported three ways:
  `Other` with text, `BrokenPipe`, and `WorkerFailure::Stopped`. Move the promise and the thread handoff to
  one crate, parameterised by admission. `WorkerFailure` of the proxy is the best model for the error.
- **`Reactorless`** is a name for what the file is not. `promise.rs` would do.
- **Driver limits are in the engine.** `tls/limits.rs`, module `scheduling`, holds poll budgets, thread counts
  and idle times that only `stream/` uses. The engine has no executor and no threads. A test there even
  includes `../stream/asynchronous/tokio_io.rs`. Move them to `stream/limits.rs`. `MAX_QUIET_BYTES` and the
  compile-time relations between driver and engine bounds can be asserted from the driver's side.
- **`StreamStop { error, send: bool }`** is defined at the end of `tls/connection/mod.rs` and says what the driver
  should do with pending output. The bool should be `Pending::{Deliver, Abandon}`. `take_in_async` and both
  signer paths construct it by hand after `abort_with_alert(InternalError)`, so "local fault: tell the peer
  internal_error, then report" is written at each. One `Connection::fail_locally(error) -> StreamStop` would
  own it, and `Error::alert()` would choose the alert.
- **Feature gates.** `any(feature = "tokio", feature = "futures-io")` stands in more than fifty lines of the
  crate (12 in `stream.rs`, 7 in `drive.rs`, 13 in `tls/limits.rs`, 17 in `stream/tests.rs`). The async core
  needs neither crate, apart from the yield in `look_again`. Compile it always, or gate it by one internal
  `async` feature that both enable.
- **`stream.rs`** begins with over a hundred lines of rules about errors, retries and splitters. Much of that
  explains what the types do not say. CON-068, STR-103 and CON-070 should make a good part of it unnecessary.

## STR-109 - Tests and examples of the TLS streams

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

- **`tests/drivers.rs` is not about drivers.** `drivers_reject_bad_name_and_dates`,
  `drivers_tell_certificate_failures_apart`, `drivers_tell_platform_failures_apart`, `drivers_tamper` and
  `drivers_excluded_configuration` use no `TlsStream` at all. They test certificate judgement, records and
  the group registry over a bare `Connection`. `drivers/http.rs` is a ureq test beside `ureq_projects.rs`. Split by
  subject, and let the ureq tests move with the connector.
- **The async handshake tests** are in `stream/tests/handshake_async.rs` but are mounted with `#[path]` below
  `sides.rs`, to inherit its `Wire` impls and wakers. `sides.rs` has over a thousand lines and covers wakers,
  budgets, closing, loss, handoff and Tokio's budget. Extract the async fixtures, then make the topics
  siblings: `wakers`, `budgets`, `closing`, `loss`, `handshake`. The blocking and async tests of one rule could then
  stand side by side, which is how the code is organised.
- **`Pipe`** in `stream/tests.rs` has some thirty fields, many of which exclude each other (`room`, `full`,
  `flushes`, `slow`, `void`, `broken`, `brittle`, `silence`, `ended`, `script`), and `script` indexes directions by
  `usize` constants. The `script` of `Cue`s is the better design and could absorb most of the others.
- **`support::identity(kind: &str)`** and the string parameters of `openssl.rs` (`suite`, `group`, `kind`, `scheme`)
  take any two in the wrong order. An enum `KeyKind` would be enough.
- **Not covered**, as far as I could find: that the process-wide verifier cap and the crew's cap interact as
  documented (BUG-041), since the unit tests of `Checks` use small limits of their own over the real crew;
  `into_parts` after an async shutdown (BUG-043); a constructor whose worker is lost (BUG-042).

**`examples/https_get.rs`** is fine. There is no example of `TlsStream` itself, blocking or async, though it is
the main type here.

## STR-110 - The protocol of an upgrade is stored as two serialized header lines

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`Response::switching_protocols`, `Response::upgrade_required` and `Request::upgrade` check a protocol, then
push `connection: upgrade` and `upgrade: X` into `FieldLines` as text. Everything that later needs to know
"does this message switch or advertise, and what" reads it back out of the text:

- `Response::upgrade_protocol()` is `header_value("upgrade")`.
- `Response::header` subtracts 2 from the field index in an error if that lookup finds something.
- `Response::without_header` has a special case for the names `connection` and `upgrade`, which removes both.
- `FieldLines` has `push_upgrade`, `upgrade_with_limit` and `remove_upgrade`, with rollback, only for this.
- `Request::upgrade` adds 2 to `generated` for the same index arithmetic.
- `UpgradeOffer::from_request` (`client/prepare.rs`) re-splits the `upgrade` lines it has just been given and
  parses each again in `switches_to_offered`.
- `h2::conn::ResponseHead::make` filters out `connection` and `upgrade` by name, since HTTP/2 has neither.
- `ResponseHeadRef` does hold it as data (`upgrade: Option<&str>`), so the two sources of a head already
  disagree about what it is.

The matching rule "101 and 426 need a protocol, no other status may have one" is written out in
`Response::validate` (`matches!(.., 101 | 426)`), `Selection::check` in `server/plan.rs` (numeric patterns),
and `HeadSource::check for ResponseHeadRef` (`self.status == 426`). `Response::new(FinalStatus::SWITCHING_PROTOCOLS)`
compiles and can never be sent on either protocol. `FinalStatus` itself is defined as `101 | 200..=599`, so
"final" includes a status that is not one.

Suggested shape: `FinalStatus` is `200..=599`. A response is `Final { status, .. }`, `Switch { protocol: Protocol }`
or `UpgradeRequired { protocols: ProtocolList }`, or a `Response` with one field `upgrade: Upgrade` of those kinds.
`Protocol` already exists as `grammar::Protocol`, but is `pub(crate)`, borrowed, and thrown away after the check.
The HTTP/1.1 writer alone emits the two lines, and HTTP/2 ignores the field. `Selection`, the three status
matches, the pair functions of `FieldLines`, the filter in h2 and the index arithmetic all go.

## STR-111 - `PeerError` says two things: which rule, and that a peer broke it

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`PeerError` is documented as "a failure parsing peer input". It is also what purely local operations return:

- `OwnedRequestHead::build` and `OwnedResponseHead::build` return `PeerError` for a head that this process made.
  `OwnedRequestHead::set_headers`, on the same type, returns `UsageError::InvalidRequest(PeerError)` for the same
  situation. Callers of `build` have to do the wrapping (`straumr-server/src/web/build.rs`).
- `TryFrom<http::StatusCode> for Status` fails with `PeerError::InvalidStatus`.
- `check_target` returns `PeerError`; `Request::new`, `send_connect` and `validate` each map it to something else.
- `check_field_parts` returns `PeerError` and `check_field` maps it back to `UsageError` variant by variant.
- The reverse exists too: `Protocol::parse` returns `UsageError`, and `switches_to_offered` uses it on the
  peer's bytes and discards the error.

`PeerError::status()` answers 400 for `InvalidStatus`, `UnexpectedUpgrade` and `UnexpectedData`, which only a client
can meet, so the status means nothing there. `straumr-ws` wraps the type as `RequestRefusal::HttpHead(PeerError)`
also for `from_request`, where the head came from another layer.

Suggested shape: a neutral `HeadRule` / `FramingRule` / `ChunkRule` (what is wrong), and attribution outside it:
`Refused::ByPeer(rule)` from the engines, `UsageError::Built(rule)` from builders. `status()` belongs to the
request-reading side only.

## STR-112 - The position of a bad field is a wrapper that may silently not apply

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`UsageError::at(section, index)` turns nine of the variants into `UsageError::Field(FieldFailure)` and returns every
other one unchanged, without a sign. `FieldFailure::cause` is `&'static UsageError`, so its type allows
`Field(Field(..))` or `Field(MissingHost)`. A caller who wants to branch on "invalid header name" must match both
`UsageError::InvalidHeaderName` and `Field(f) if *f.cause == InvalidHeaderName`.

Both forms do reach callers: the builders, `write_head`, `send_connect` and the trailer calls attach a position;
`OwnedRequestHead::set_headers`, `wire::upgrade_field` and `fields::validate_trailer` do not, although `set_headers`
knows the index. The position is lost there.

Make the nine a `FieldRule` enum. `validate_field -> Result<(), FieldRule>`, and `UsageError::Field { section, index, rule }`
is the only way for one to get into `UsageError`. The compiler then finds the sites that forget the position.

## STR-113 - A limit is erased into `PeerError` and then recovered with `unreachable!()`

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`Limits::over_*()` return `PeerError`. `ByteBudget::new` and `SectionBudget::new` (`parse/scanner.rs`) need the number
and the kind, so they do `let PeerError::OverLimit(over) = error else { unreachable!() }`, twice, and
`usize::try_from(over.max()).expect(..)`. The `over_*` functions should return `OverLimit`, with
`From<OverLimit> for PeerError`. `ByteBudget` then holds an `OverLimit` and cannot be made from anything else.

Next to it: `BodyLimit` is the only limit with a type. Every other setter and getter of `Limits` is a bare `usize`,
bytes and counts alike (`try_with_max_headers(count)` beside `try_with_max_header_bytes(bytes)`).

## STR-114 - A scanned head travels as three loose arguments

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`interpret_request(head: &[u8], start_line: usize, fields: &[Field], limits)` and `interpret_response` take the bytes,
the length of the first line and the spans separately. They come from `ServerConn::poll_head`, `ClientConn::poll_head`,
`ParsedRequest::interpret`, `ParsedResponse::interpret`, `OwnedRequestHead::indexed`, `UpgradeHeadScan`, and h2's
`map`, which computes `start - 2` by hand. `parts::build` returns `(IndexedHead, usize)`, `parts::scan` returns
`(Vec<Field>, usize)`. Nothing says that the three belong together, while `Span::text` panics
(`expect("validated ASCII text")`) if they do not.

A `ScannedHead<'a> { bytes, start_line, fields }` that only the scanner (and h2's projection) can make would state it.
`IndexedHead` is the owned form and should hold `start_line` as well. `HeadFacts` in `raw.rs`, a struct around one
field `info`, would go.

## STR-115 - An empty body has two spellings in `BodyFraming`

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`BodyFraming::None` and `BodyFraming::Length(0)` mean the same. The interpreter always gives `None`, but the type does
not say so: `Decoder::start` handles both, the reference driver panics on the second ("no length is zero"), and
`RequestHead::content_length` exists partly to tell the two apart. Use `Length(NonZeroU64)`.

`BodyFraming::ends_at_head` starts a `Decoder` to answer whether there is a body. Its only production caller is
`H1Engine::poll` in `straumr-http`, which then has to remember `bare` and poll once more in `response_end` for the
`ResponseEnd` it skipped. If `ClientEvent::Response` carried `end: bool`, as HTTP/2 events do, the function, the flag
and the extra poll would all go.

## STR-116 - `Encoder` is both a header value and a running counter

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`push_framing(out, encoder)` prints `content-length` from `BodyLength::remaining()`. That is the declared length only
because it is always called before the first `write`. The type permits the wrong order. The header should be written
from the declaration (`Announced`), and the counter made from it afterwards.

Around it are seven types for the body of a message: `OutBody` with an inner `Framing`, `OutgoingBody`, `Announced`,
`Encoder`, `Delivery`, `BodyPlan`, and `BodyFraming` for the receiving side (h2 adds `ResponseFraming`). `OutBody` and
`OutgoingBody` differ only in whether the bytes are there. Three would do: what the application declares, what the head
announces, and the counter of an open stream.

## STR-117 - Smaller axes of the HTTP/1.1 core

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- `is_h2_preface(..) -> Option<bool>`: three answers in a bool. An enum `Matches / Differs / Undecided`.
- `RetryAfter::{DelaySeconds(u64), UnixSeconds(u64)}`, `HttpDate::parse_unix_seconds(&str, now: impl Into<Option<u64>>) -> Option<u64>`,
  `from_unix_seconds(u64)`, `DateCache::update(u64)`: a moment is a bare `u64`, as is a duration beside it. The parser
  may return a moment that the formatter cannot show, which is only documented, and `web/files.rs` filters against
  `MAX_SECONDS` by hand. `DelaySeconds` should be a `Duration`, and the moment a `UnixSeconds` in `straumr_base::calendar`.
- `set_report_trailers(bool)`, `set_report_informational(bool)`, `HeadScanner::advance(.., store: bool)`,
  `start_budget(.., whole: bool)`, `SectionBudget::new(.., trailer: bool)`. The last two are the existing `HeadKind`.
- `Span` has public fields and is shared by every head. A span of one head used on another gives other bytes or an
  empty slice.
- `ResponseContext` has `From<Method>`, which quietly means "no proxy". For an absolute-form request that ignores
  `Proxy-Connection: close`, as its documentation has to explain. An explicit constructor would make the caller say it.
- `ResponseHead::reason()` returns `""` for an absent reason and for one that is not UTF-8.

## STR-118 - A request head is HTTP/1.1 text, also when it is not

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`RequestHead` is a view over HTTP/1.1 bytes, spans and a `RequestInfo`. An HTTP/2 request is therefore *written out* as
HTTP/1.1 (`map` in `h2/conn/fields.rs`), with an invented `transfer-encoding: chunked` when no length is known, and then
`interpret_request` searches it for spaces and parses it. Consequences:

- `version()` says `Http11`, `persistence()` says `KeepAlive`, and an extended CONNECT says `GET`. h2 returns the real
  method, scheme and protocol beside the head.
- `end_to_end_headers()` and `headers()` show a field the client never sent.
- The h1 budgets have to be replayed (CON-078), and `Limits::field_list_size` in `h2/bounds.rs` is 60 lines that work out how
  large an HTTP/2 list may be so that the limits of a text that is not on the wire are what binds.
- h2 imports `parse::scanner::{start_budget, SectionBudget}`, `headers::IndexedHead`, `body::Encoder` and
  `wire::write_request_line`: the shared layer is the HTTP/1.1 implementation.

The seam should be the message. A `RequestHead` of method, target (`Origin / Absolute / Authority / Asterisk` as an enum
that holds its parts), authority, fields and content length, all of which both protocols have, and around it an
`h1::ReceivedHead` with version, persistence, upgrade offer and raw spans, and an `h2` one with scheme, `:protocol` and
marks. Fields can stay as bytes plus `FieldSpan`; that storage is good and does not depend on `": "`. The rules that
`map` wants from the interpreter (host grammar, target grammar, one `content-length`) are plain functions already.

This is a large rewrite that touches the server, ws and both engines. I think it is right. Every further HTTP/2 feature
otherwise pays the detour, and an HTTP/3 engine would pay it a third time.

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

A request that arrives in HTTP/2 is decoded into a `HeaderList`, checked, written out as an HTTP/1.1 head
into a new `Vec`, indexed, and run through the HTTP/1.1 interpreter. That buys one strictness and one type,
which are worth having. The price:

- **Two full copies** of every request head, one of them in the wrong syntax.
- **The projection says things that were never sent.** The application sees `transfer-encoding: chunked`,
  one joined `cookie`, a moved `host`, version HTTP/1.1, and `GET` for an extended `CONNECT`. The scheme and
  the never-indexed marks are lost, which is why `ReceivedRequest` lends the original list as well and
  documents what differs.
- **Limits are measured in HTTP/1.1 lines.** `Limits::field_list_size` in `h2/bounds.rs` exists to invert
  the rendering: how large must a list be allowed to be so that the line limits are the ones that bind? It
  needs three documented exceptions.
  `check_trailer_limits` measures trailers as lines that nobody writes.
- **Oversized requests need a second parser.** `h2/request_meta.rs`, `over_budget` and the `Summary` hooks
  in the HPACK decoder exist so that a head that was not stored can still be measured as the HTTP/1.1 line
  it would have been, to choose between 414 and 431.

The alternative is a version-neutral request head in `straumr-http-core`: method, target form, scheme,
authority, version, body framing (`None`, `Length`, `Unmeasured`), and an indexed field section with a
sensitivity mark per field. The HTTP/1.1 parser and the HTTP/2 mapper both build it. The shared checks
(`check_target`, host rules, content length, expectations) take values, not a buffer with a start line in
it. Most of them do already. `RequestInfo` in `parse/interpret.rs` is nearly this type: what ties it to
HTTP/1.1 is that everything is a span into one head.

Limits would then be stated once in neutral terms (target length, field count, field size, section size),
and each version adds its own wire budgets. The outgoing side gains the same way: CON-093 and CON-076 are both the
absence of a neutral message plan.

This is a big change across the crate, the server's request type and the fuzz model that compares the two
renderings. I think it is right. The equality of strictness it must keep can be tested directly, by giving
both versions the same request and comparing the neutral head.

## STR-119 - The crate root is "shared" and "HTTP/1.1" in one bag

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`h2` is a module; HTTP/1.1 is everything else, flat. So `client.rs`, `server.rs`, `buffer.rs`, `chunked.rs`, `raw.rs` and
`parse/` are siblings of `status.rs`, `method.rs`, `date.rs`, `scheme.rs` and `grammar/`. `straumr_http_core::ServerConn` is the
HTTP/1.1 one and `h2::conn::ServerConn` the other; `ResponseHead` is a received head at the root and an outgoing one in h2;
`Limits` is mostly HTTP/1.1, with a `Setting` enum and bounds for h2 inside (`limits.rs` imports `h2::bounds`,
`h2/bounds.rs` implements a method on `Limits`, `http_types.rs` imports `h2::hpack::HeaderList`).

Proposed layout:

- `message/`: method, status, target and authority, fields and their table, body declarations, expectation, protocol,
  date, entity tag.
- `h1/`: scan, interpret, chunked, buffer, wire, client, server, limits.
- `h2/`: as now, with its own settings.
- `error`: per layer (STR-111).

## STR-120 - Files of the HTTP core that do several jobs

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- **`raw.rs`**: `RawHead`; owned request *and* response heads; editing heads; layout validation; and `ParsedRequest` with
  `parse_request_head`. The response counterparts of the last two are in `parse/response.rs`. `parse/request.rs` holds only
  the view. Split into `head/view`, `head/owned`, `head/edit`, `head/stateless`, the same for both directions.
- **`write.rs`**: the trait `Output`, `BodyPlan`, `ResponseHeadRef`, two methods of `ServerConn`, and tests about body tokens.
- **`impl ServerConn`** is spread over `server.rs`, `server/plan.rs` and `write.rs`. CON-075 shrinks it to one file.
- **`body.rs`**: token identities, decoder, chunk line parser, length counter, encoder. Receiving and sending share nothing.
- **`forward.rs`**: the request half has an owner of the whole decision, `Request::forward_from`. The response half has only
  `end_to_end_headers`, which yields `content-length`, which `Response::header` then refuses as reserved. The obvious loop
  fails, and each proxy author has to find out. There should be a `Response::forward_from`.
- **`tuning.rs`** is the file of private numbers, and also defines the public type `RefusalDrain`. That is a policy of drivers
  (a timeout and a byte count after a refusal). Its users are `straumr-server` and `straumr-ws`. A sans-IO core that "does no
  I/O" should not own a linger timeout.
- `MethodSet`, `fallback_method` and `write_allow` are used by the router of `straumr-server` alone. They are routing and
  belong there.

## STR-121 - `wire::upgrade_*` are an unguarded side door

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`upgrade_get`, `upgrade_field`, `upgrade_tokens` and `status::write_status_line`, `write_refusal_head` are public for
`straumr-ws` alone, which builds its opening request, its 101 and its refusals line by line. `upgrade_field` accepts
`content-length`. The rules that `ClientConn` and `ServerConn` own (one host, no reserved name, the head ends once) are
rebuilt in ws with `reserved`, `check_extra` and a counting `Output`. With the borrowed heads of CON-074 and CON-075, ws could
write through the same writer and these functions would go.

## STR-122 - Public surface of the HTTP core without a user in the family

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

Worth a decision each, since every one costs tests and constrains changes:

- Pipelining in `ClientConn`: `Admission::Pipeline`, the queue, `pipeline_depth`, `can_send`, `outstanding`, and parts of
  `settled` and `progress`. `straumr-http` keeps depth 1. This is the largest source of states in the client engine.
- `ClientLeniency` and the obs-fold rewrite (`client/scan.rs`), with its own fuzz target and property tests.
- `ChunkedDecoder` and `remaining_chunk_data`.
- Reported trailers in either engine: `straumr-http` drops trailers in both protocols.
- `with_buffer`, `into_buffer`, `HeadStorage`, `ServerConn::requests_served`, `response_body_length`, `length_reached`,
  `ClientConn::progress`, `ClientConn::shrink_idle`, `send_informational`.

If they stay as offers to others, fine. Pipelining and leniency I would remove.

## STR-123 - Operations that drivers of HTTP/1.1 have to fake

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- `HeadErrors::response` in `straumr-server/src/exchange.rs` answers a head that timed out. The engine refuses to answer a
  head that has not failed, so the driver calls `feed_eof()` and drops the result of `poll()` to *make* it fail. The engine
  needs `ServerConn::give_up_on_head()`.
- `handoff_read_bound` and `reusable_after_drain` on `ClientConn` exist for the proxy handshake. The first knows how a head
  ends (`4 - suffix`), beside the scanner. That is the scanner's knowledge.
- `would_hand_off` has to be asked before `prepare_response`, by three drivers. `PreparedResponse` knows the answer: with
  `prepared.hands_off()` nobody could forget the order.

## STR-124 - `client` as a feature of the HTTP core

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`cfg(feature = "client")` appears about 40 times in 16 files of the scope, on enum variants, match arms and single functions
(`Message::Response`, `Encoder::Discard`, `Selection::Receive`, five of the `over_*`). It forces shapes, such as
`Message::response()` returning an `Option`. Only `straumr-server` builds without it. After STR-119 the feature could sit on one
`mod h1::client` line, or go.

## STR-125 - The HTTP/1.1 test crate and the tests

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- **The cycle.** `straumr-test-http1` depends on `straumr-http-core`, which has it as a dev-dependency. Unit tests of the core
  therefore see two copies of the crate, and can use the reference only where it returns primitives (`chunk_size`,
  `TRAILER_FORBIDDEN`). `reference.rs` says that it must be independent, but returns the crate's `PeerError`. Split it: a
  crate with the reference and its own error type and *no* dependency, usable from unit tests, and the drivers.
- **Two of everything in the drivers.** `run_server` with `Ev` and `observe_server` with `Seen` both drive a `ServerConn` and
  answer each request. One driver and a conversion would do. `first_offered` filters with `is_protocol` what
  `upgrade_protocols()` has already filtered.
- **Copies.** `Op`, `op` and `mutate` in `tests/prop_reference.rs` are those of `tests/support/differential.rs`.
- **Layout by technique, not subject.** `adversarial`, `smuggling`, `conformance`, `rfc_cases` and `prop_*` say how a test was
  written. `Expect: 100-continue` is tested in `interim.rs`, `adversarial/early_responses.rs`, `connection_control.rs`,
  `conformance.rs` and `forwarding.rs`; upgrades in `tests/upgrade.rs` (which is about `UpgradeHeadScan`),
  `adversarial/upgrade.rs`, `client/tests.rs`, `write.rs` and `connection_control.rs`. Names such as
  `test_reserved_names_0_4_are_refused_in_any_case` record a release. `alloc.rs` and `redaction.rs` test h2 as well. Directories
  by subject (head, body, expect, upgrade, persistence, forwarding), with the technique in the file name, would show gaps.

## STR-126 - Silent fallbacks where an invariant of the parser would be broken

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

**Silent fallbacks where an invariant would be broken.** `Buffer::unread`, `from`, `range` return `&[]` for a bad range and
`consume` clamps; `ParsedRequest` uses `input.get(..len).unwrap_or(input)`; `ResponseScanner::advance` uses
`msg.get(..visible).unwrap_or(msg)`, which on an error would show the scanner *more* than the fold rewriter allows. All
are unreachable today. In a parser whose worst bug is a wrong accept, they should panic or return an error. `Span::text`
does.

## STR-127 - `#[non_exhaustive]` on enums that callers must handle in full

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

**`#[non_exhaustive]` on enums that callers must handle in full.** `ServerEvent`, `ClientEvent`, `BodyFraming`, `Parsed`,
`ChunkStep`, `OutgoingBody`. Callers end in `_ =>` that is an internal error at run time, or a silent choice:
`forward_from` sends no body for an unknown framing, and `sections.rs` reads an unknown `Parsed` as incomplete. `BodyPlan`
is exhaustive, with a comment saying why. The same reason holds for these.

## STR-128 - Names used twice and redundant checks in the HTTP core

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- **Names used twice.** `Progress` (public phase, and a private struct in `body.rs`), `Selection` (`grammar.rs`,
  `server/plan.rs`), `ContinueState` (public in `client.rs`, private in `server.rs`), `State`, `ResponsePhase` (client and
  server), `Framing`.
- **Redundant checks.** `is_authority` in `interpret.rs` tests for an empty host before a port, which `authority_parts` refuses
  already. `Exchange::finish` tests `is_upgraded()` after `!is_keep_alive()`, which includes it.

## STR-129 - Trailers are written whether or not the request said `TE: trailers`

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

**Trailers without `TE`.** `end_body_with_trailers` writes them whether or not the request said `TE: trailers`, and the
engine does not expose the question. Allowed, but a driver cannot see that it is making the choice.

## STR-130 - `Event::Reset { cause, unprocessed: bool }`

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

The engine has the right type internally. `ResetOutcome` is `Refused`, `Excluded { .. }` or `Other(cause)`,
and only the first two can mean "unprocessed". `Queued::into_event` flattens it into a cause and a free
`bool`. So `Local(..)` with `unprocessed: true` can be written, and the docs need "always false on a
server". The client then rebuilds the enum as `ExchangeEvent::Unprocessed` or `ExchangeEvent::Reset`.
Publish the enum. This bit decides whether a request may be sent again, so it is the one bool here where a
wrong value costs most.

## STR-131 - `ConnErrorKind` and `ConnectionBudget` say the same thing twice

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`ConnErrorKind` has `ContinuationFlood`, `HeaderBlockTooLarge` and `ControlFlood` as bare variants and
`OutputBacklog { queued, limit }` with its numbers. `ConnError` adds `budget: Option<ConnectionBudget>`
with a variant for each. `ConnError::with_config` rebuilds the budget from the kind, the
configuration, and whatever field block is still in `assembly.active` when `fail` runs.
`is_abuse()` is `budget.is_some()`.

Make it `ConnErrorKind::Budget(ConnectionBudget)`, built where the budget is crossed, where the limit and
the stream are at hand. The `Option`, the reconstruction and the parallel list all go, and `Display` can
print the limit for every one of them instead of only for the backlog.

## STR-132 - Stream identifiers: the newtype is defeated

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- `ClientId(u32)` exists, but implements `Borrow<u32>`, so every lookup is
  `self.streams.get(&stream.value())` with a raw number, and any `u32` does.
- `Ordered<T, K>` (`conn/ordered.rs`) is keyed by `u32`. `Late::id` is `u32`. `pending_priority` is a
  `BTreeMap<u32, _>`. `State::Draining { last: Option<u32> }` is a raw number that has to be turned
  back with `StreamId::new(last).expect("valid stream ID")` at two places, and `remember_late` has a third.
- `StreamId::ZERO` stands for "the connection". `frame/mod.rs` has the right types privately
  (`Destination`, `NonzeroStream`) and does not use them in `Frame`: `Frame::Data { stream: ZERO }` can be
  built, is refused by `encode`, and `write_frame` then panics on it.

Proposal: `StreamId` is nonzero. `WindowUpdate` carries `FlowTarget::{Connection, Stream(StreamId)}`.
`ClientStreamId` is the only key of all five maps, and drops the `Borrow<u32>`. The wire form of a last
stream is its own type, since `0` is meaningful in `GOAWAY`: `LastStream::{None, UpTo(StreamId)}`.

The server driver repeats the pattern: `BTreeMap<u32, Box<Stream>>`, and `Queue { first: u32, last: u32 }`
in which zero means none.

## STR-133 - Window arithmetic is bare `i64` and `u32`

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`recv_window`, `send_window`, `unreleased` and `excluded_window` on the connection, `recv_window`,
`send_window` and `unreleased` on each stream, `Late::window`, and `Windows` with two more. The rules are
spelled out at each use:

- "Would this overflow 2^31 - 1?" in the connection `WINDOW_UPDATE` arm, in its stream arm, and in the
  `SETTINGS` arm.
- "How much is available?" as `> 0`, `.max(0)` or `usize::try_from(..).unwrap_or(0)` in `take_writable`,
  `can_write_data`, `send_data`, `stream_send_window` and `connection_send_window`.
- The length of one `DATA` frame goes `u32` to `i64` to `u32` twice within the arm, with
  `unwrap_or(0)` on the way back.

Two types cover it. `SendWindow`: `credit(n) -> Result<_, Overflow>`, `shift(delta)`, `debit(n)`,
`available() -> usize`. `ReceiveWindow`: `receive(n) -> Result<_, Overrun>`, `release(n) -> Option<Increment>`,
`grow(n)`. The connection and each stream hold one of each. `credit_is_due` becomes private to the second,
and `Increment` (private in `frame/mod.rs` today) becomes what it returns, so a zero or oversized increment
cannot reach `encode`.

## STR-134 - A setting is checked, then forgotten

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Config` validates its table sizes, stores `u32`, and `Connection` turns them back with
`TableSize::new(..).expect("valid HPACK table size")` at three production sites. The type exists. Store it.
Windows and frame sizes deserve the same (`WindowSize`, `FrameSize`).

On the peer's side, `Settings::iter` yields `(SettingId, u32)`. The `SETTINGS` arm compares `value == 1`
and `value == 0`, and `apply_checked` does `value == 1` again. An iterator of a typed parameter
(`InitialWindowSize(WindowSize)`, `EnablePush(bool)`, `Unknown(..)`) checks once at the frame.

## STR-135 - Which method is being answered

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

What may be sent depends on the method, and four encodings of it meet on the server:

- `Stream::method: Kind`, which is `Kind::Other` when the method is unknown.
- `ServerStream::unknown_method()`, derived from `refusal.head.method().is_none()`.
- `ResponseHead::kind: Option<ResponseKind>`, where `None` means unknown method.
- `Option<&Method>` that the driver threads through `Conn::refuse` and `refusal_head` to choose between
  `ResponseHead::new` and `ResponseHead::without_content`.

The driver also supplies the method from the projected head, which says `GET` for an extended `CONNECT`.
`ResponseHead::send` therefore re-checks against the stream and returns `SendError::Status` if the caller
got it wrong. That is a value somebody can mint without saying where it came from.

`Event::Request` could hand out an opaque `ReplyTo`, holding the stream and `Known(Kind)` or `Unknown`, for
accepted and oversized requests alike. `ResponseHead::new(&reply_to, response, date)` can still run on any
thread, the mismatch cannot be written, and `without_content` becomes a case of `new`.

HTTP/1.1: `answer_method` falls back to `GET`, so the refusal has a body. HTTP/2: `without_content`, a head
alone, with the reasoning written out. Both are safe (HTTP/1.1 closes afterwards), but this is one question
with two answers, and only one of them is argued. this entry gives it one place.

## STR-136 - Request target and method can contradict each other

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`RequestParts { method, target }` accepts `CONNECT` with an origin target, or `GET` with
`RequestTarget::connect`. `Section::request` finds out and answers `SendError::Field(Malformed::Path)`,
which is not what is wrong. Make it an enum: `RequestParts::Connect { authority, .. }` and
`RequestParts::Origin { method, scheme, authority, path, .. }`, the second with a method type that is not
`CONNECT`. Received requests already have exactly this shape in `RequestForm`.

## STR-137 - Bool pairs and tuples at the edge of the HTTP/2 API

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- `SendProgress { accepted: usize, ended: bool, wait_writable: bool }`: `ended` implies everything was
  taken, and `wait_writable` is "not everything was taken". Of eight combinations three exist:
  `Partial(usize)`, `Taken`, `Ended`. Both production drivers discard both flags (`.map(|p| p.accepted)`)
  and recompute them from lengths.
- `end_stream: bool` in `send_headers` and `send_request`. `DataOffer::{More, End}` is the better pattern,
  and is used for `send_data` only.
- `Probe` is an enum where the call happens, but `awaiting_ping()` is a bool the client pairs with its own
  `ping_end: Option<Deadline>` and `probe_bytes`.
- `finish_trailers(.., request: Option<&Limits>, ..)`: the presence of the limits doubles as "this is a
  request" and selects the field rule. That is a role hidden in an option.
- `Probes::confirm` returns `bool`, after which the caller compares the payload with `SHUTDOWN_PING` again
  to learn which probe it was. Return the kind.

## STR-138 - Errors of HTTP/2 that name a rule but not the place

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`SendError::Field(Malformed)` says "a field value has a byte or whitespace that is not allowed" for a
request with forty fields, and not which one. The HTTP/1.1 side of the same crate has
`UsageError::Field(FieldFailure { section, index, cause })` for precisely this. `Section::check` iterates in
order, so the index is there.

Other lumps:

- `SendError::Body` covers a body on `CONNECT` or `TRACE`, a body on a response that has none, a
  100-continue expectation without content, and a length mismatch.
- `SendError::Status` covers an invalid status, a 1xx that ends the stream, a 2xx to `CONNECT` through
  `ResponseHead`, a status below 400 for an oversized request, and a head planned for another method.
- `SendError::OutOfOrder` covers "already sent", "still due" and "tunnels have no trailers".

The client's `_ => invariant_from(e)` (BUG-049) is what a caller does with an enum like that.

## STR-139 - A checked section is lent as an unchecked list

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`hpack::CompleteSection` is "a section for which no fields were discarded". It is used internally and then
dropped: `Event::Response`, `Event::Informational`, `Event::Trailers` and `ReceivedRequest::fields` lend
`&HeaderList`. `HeaderList::iter` and `get` answer an oversized list with "no fields" instead of failing,
which is a trap for whoever holds the wider type. Lend `CompleteSection`. Better still, a checked section
that separates the pseudo-fields from the regular ones, so that consumers need no
`!f.name.starts_with(b":")` (`ReceivedRequest::forward` does this by hand).

## STR-140 - `conn/mod.rs` is eight files

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

It holds, in this order: the module list with two types between its parts (`Identity`, `ClientId`),
`Config` with some 25 setters and getters, four large configuration tests, the release rule and its test,
probes, budgets, `Receiving`, the send API's types and errors, stream state, late streams, receive credit,
half-stream state, the sealed role trait, `Connection`, the frame handler, flow control and sending.
`conn/server.rs`, `client.rs` and `buffers.rs` begin with `use super::*` and reach into its private fields.

Seams that the state already follows:

| Module | Owns | From today |
|---|---|---|
| `config.rs` | `Config`, budgets, growth | `Config` and its tests |
| `flow.rs` | `SendWindow`, `ReceiveWindow`, parked credit, growth | `recv_window`, `send_window`, `unreleased`, `windows`, `ReceiveCredit`, `credit_is_due`, `bdp` |
| `retired.rs` | What is known of streams that are over | `recent_resets`, `reset_order`, `late_cap`, `forgotten`, `closing`, `excluded_window`, `Late`, `late_*`, `remember*`, `hold_slot`, `identity` |
| `settings.rs` | What was announced, what is in force, what the peer said | `config` in part, `settings_unacked`, `peer`, `send_preface`, the `SETTINGS` arm |
| `output.rs` | Bytes, positions, boundaries, unread answers, probes | `OutputQueue`, `Probes`, `write_frame`, `answer`, `count_answer` |
| `shutdown.rs` | `State`, `cut_off`, `peer_goaway`, `is_done` | the same |
| `exchange.rs` | One stream's two halves | `Stream`, `Half`, `answer`, `end_*` |
| `receive.rs`, `send.rs` | Frame handling and the send API | the rest |

`retired.rs` is the one I would extract first. Five fields and nine functions work together to answer "what
may still arrive for a stream that is gone, and who pays for it", and they touch nothing else but the
ledger.

## STR-141 - The role is a type parameter used as a runtime flag

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Connection<R: Role>` branches on `R::CLIENT` or `!R::CLIENT` at more than twenty places, and the sealed
trait has six hooks on top. The struct carries both roles' state:

- Only a server uses `closing`, `excluded_window`, `pending_priority` and `last_peer_stream`.
- Only a client uses `next_stream`, `forgotten`, and `OutputQueue`'s `required` and `units`.

The docs mark these fields "Server:" and "client's". Move them to `R::ConnState`, and turn the
branches that are policy into methods: what completes an exchange, who pays for a peer's reset, whether a
slot is held, whether output can be withdrawn, what `last_stream` is. A role-specific call in shared
code then fails to compile rather than doing nothing. If that leaves the shared part thin, two connection
types over one shared `Core` would be simpler than one generic type.

## STR-142 - `Half` allows states that cannot be

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

One enum serves both directions of both roles. `AwaitingHead` only makes sense for the half that carries
the response, `PendingConnect` only for the half that carries the request. `opening_stream` first builds a
stream whose request half is `AwaitingHead` on a server and lets the caller overwrite it. `answered()` has to
test both halves because it does not know which one is the response. `answer()` loops over both and skips.

A stream is an exchange: a request half (`Content(left)`, `Ended`) and a response phase (`Due`, `Content`,
`Ended`), or a tunnel with two open sides once `CONNECT` was granted. Name the halves `request` and
`response`, and let the role say which is incoming. `answered()` becomes a look at one field, and
`remaining`, `check` and `commit` lose their cases for impossible states.

## STR-143 - One `Config` for two roles

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`connect_protocol`, `request_limits` and most of what `max_concurrent_streams` says are a server's.
`client_stream_limit` and `max_interim` are a client's. `max_concurrent_streams` means "admission" on a
server and "size of three budgets" on a client, documented as such. Every setter's docs carry
"Server:", "On a client" or "A client ignores it". Split into `ServerConfig` and `ClientConfig` around a
shared `Transport` part (windows, frame size, tables, budgets, output). The three derived budgets could
then take an explicit "expected concurrency" instead of borrowing the admission limit.

The server's `Http2` re-exports eleven of these setters, each with its own `match`. If the engine's
configuration were split by role, `Http2` could expose the server part itself and drop the wrappers, with
the few forced values (`auto_release`, `connect_protocol`, `max_output`) applied last.

## STR-144 - HPACK depends upward on request semantics

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`hpack/decoder.rs` takes a `Summary` from `h2/request_meta.rs`, which knows `:method`, `:path`,
`:authority` and `:protocol`, and which implements methods on `HeaderList`. `HeaderList` stores one. So the
codec knows what a request is, and the module above it reaches into the codec's type. RFC 7541 knows no
pseudo-fields.

Decode into a sink: `trait FieldSink { fn room(&self, name: Option<&[u8]>) -> usize; fn field(..); fn lost(..); }`.
`HeaderList` is the plain one. The request collector in the connection layer is another, and owns its own
summary. If STR-118 is done, the summary mostly disappears and this gets easier.

## STR-145 - Other edges and ownership around HTTP/2

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- **`limits.rs` depends on `h2::bounds`, and `h2::bounds` implements methods on `Limits`.** The generic
  module's ranges come from the version-specific one, and `Setting` and `LimitKind` list both versions'
  settings in one enum. Let each engine own its settings and ranges, with a shared `InvalidLimit<S>` and
  `OverLimit`.
- **`HeaderField::size` is implemented in `h2/hpack/mod.rs`** for a type of `message.rs`, and the client's
  admission (`client/policy.rs`) uses it to measure requests for HTTP/1.1 as well. It is a general measure
  by now.
- **`conn/priority.rs` contains a general parser for Structured Field dictionaries** (RFC 8941) with a
  priority type on top. The parser belongs beside `grammar`. RFC 9651 added dates (`@`) and display
  strings (`%`): a dictionary with either in an unrelated member is refused whole here, and the priority
  falls back to the default.
- **Names collide.** `ServerConn`, `ClientConn` and `ResponseHead` exist in the crate root and in
  `h2::conn` with different meanings. `h2::conn::ResponseHead` is an outgoing, prepared response, while the
  root's is a received one. `PreparedResponse` would be the matching name.
- **`client` is a feature for HTTP/1.1 and not for HTTP/2.** `h2::conn::ClientConn` is always built. One
  test of it, `settings_partial_feed`, is nevertheless behind `feature = "client"`, which it does not
  need.
- **`ping`, `awaiting_ping`, `acknowledged` and the drivers' deadlines** form one keepalive and goodbye
  protocol, split so that each driver keeps half its state. The engine must stay without a clock, but it
  can own the state machine and be told the time, as with `poll_at`.
- **Ending an early response.** RFC 9113 section 8.1 lets a server finish and then reset with `NO_ERROR` if
  the request is still coming. The server driver does that by hand after `ResponsePlan::Ended`
  (`Conn::send`), and so must every driver. An engine call that ends the exchange would put the rule in one
  place.

## STR-146 - Three enums for one event

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Step`, `Queued` and `Event` list overlapping cases, and `next_event` has some 60 lines translating the
first into the third. `Writable` can come from `next_writable` directly or as a `Step`. The split exists
because a step cannot borrow the input while the connection is being changed. A single queue of owned
events, holding positions for data and a marker for "the list just decoded", with one `lend(&self)` at the
end, needs one internal enum. It would also remove the ordering rule ("the event of the step itself comes
before any that it queued") and the `push_front` in `pay_for_reset`.

## STR-147 - `Paid` proves less than it says

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`conn/budget.rs` promises that no branch can forget to decide what a frame costs. The type does force every
arm to produce a `Paid`. But `Paid::by(Bound)` can be called anywhere with any reason, throws the reason
away, and `frame_step` discards the result (`let (step, _paid) = handled`). So it is a reminder, not a
proof, and the reason is lost to tests and diagnostics. With CON-092's table the decision is one match and most
`Paid` values disappear. If it stays, keep the `Bound` in it so that a test can assert why a frame was free.

The other budgets are outside the ledger: unread answers in `OutputQueue`, block bytes and
continuations in `Assembler`, late sections and windows in `Late`, the excluded window in `Connection`,
pending priorities in a map's length. One place that lists every defence with its account would make the
question "what can a peer make us do for free?" answerable by reading one file.

## STR-148 - Tests of HTTP/2

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- **Every connection test is inside the crate and uses private fields.** There is no HTTP/2 test under
  `crates/straumr-http-core/tests/`, where HTTP/1.1 has conformance, adversarial, property and differential
  suites. The published API of the engine is exercised from outside only by the drivers and the fuzzers.
- **There is no independent reference.** HTTP/1.1 has `straumr-test-http1` with a reference parser.
  HTTP/2's test peers use the crate's own `frame::encode`, `Encoder` and `Decoder`, so an error made
  symmetrically in both directions is invisible, except where the RFC 7541 vectors reach. Huffman has
  property tests, and the connection has none. A small model (stream states, windows, slots, credits)
  driven by random frame sequences is the obvious missing test, and CON-092's table would be its specification.
- **The peer is written several times:** `Client` and `Reader` in `conn/server/tests.rs`, the `C`/`S`
  mirror enums in `conn/client/tests.rs`, `devtools/fuzz/src/server/h2.rs`,
  `devtools/bench/src/server/load/h2.rs` and `devtools/bench/src/http_client/peer.rs`. A
  `straumr-test-http2` crate beside `straumr-test-http1` is the natural owner.
- **Files follow the role and not the subject.** Flow control, windows, late frames, probes and shutdown are
  shared code, tested mostly in `server/tests.rs` (some 2,500 lines). Forwarding from a server to a client
  is under `client/tests/`. After STR-140, tests should sit with `flow`, `retired` and `shutdown`, for both roles
  where the behaviour is shared.
- **`devtools/fuzz/src/http2.rs` repeats the private `BDP_PING` payload** as a literal in a word list and a
  seed. If the constant changes, the "grown" mark is no longer reached from that seed.
- **The configuration test in `conn/mod.rs` reads a file of the repository's `docs/`** through five `..`.
  It works in the workspace only, and belongs in `straumr-family-tests`, where other settings are already
  compared with the docs.

## STR-149 - Internal API of HTTP/2 that is there and not used

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- `SettingValues` is documented as "one side's settings: what it told the other side", and is used for the
  peer only. This side's announced values are spread over `Config`, `Windows` and the decoder. A
  `local: { announced, acknowledged }` pair of them would state in one place which values bind when sent
  (windows, frame size, list size) and which when acknowledged (the HPACK table).
- The peer's `max_header_list_size` is parsed, stored and never read. A request or response larger than the
  peer has said it takes is sent anyway. It is advisory, but a caller could be told before the round trip.
- The peer's `enable_push` is stored and never read.
- `CompleteSection::visible_size` has no caller.
- `ConnError::is_abuse` has only test callers. The client matches on `budget()`, and the server reports the
  error whole.
- `Event::Writable` is ignored by both production drivers (CON-090, CON-091).
- `Config::auto_release` is used only by tests and benches. The server turns it off explicitly.
- Tunnels and forwarding (`connect_protocol`, `RequestForm::ExtendedConnect`, `Protocol`,
  `ServerConn::protocol`, `RequestTarget::connect`, `ReceivedRequest::forward`, `RequestMarks::received`,
  `StatusField`'s mark) have no production caller in the workspace. The server's `const ENGINE` turns
  extended CONNECT off, and the client refuses `CONNECT` at admission. This is published API, so that alone
  is no fault, but a client cannot send an extended `CONNECT` at all (`forward` refuses it), so half the
  feature is missing: the peer's `SETTINGS_ENABLE_CONNECT_PROTOCOL` is checked for being withdrawn, and
  otherwise unused.

## STR-150 - Repeated lookups of a stream, and a vector per encoded list

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**One `DATA` frame looks its stream up in the `BTreeMap` up to five times**: `get_mut`, `stream_released`,
`release`, `end_peer` and `close_if_done`. With flow control as a value on the stream (STR-133), one borrow is
enough. Sending has the same shape (`send_data`, `mark_stream_output`, `end_local`, `close_if_done`).

**`Encoder::encode`, the public one, collects all fields into a `Vec`** to check string lengths before it
changes the table. `begin` is the path the connection uses, and has no such cost.

## STR-151 - A connector's error is the client's error

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`transport::Connector::connect`, `Router::route`, `ForwardRequest::authorize` and
`ForwardExchange::{before_write, response}` all return `crate::Error`. That type can carry
a `CallRecord` (origin, dispatch, `unprocessed`, stream, lost attempts) of *some* request. A
foreign connector can therefore hand in evidence about another request. The code defends
against this by hand at every seam:

- `Error::connector_failure` clears `call` and `provenance`, called from `transport::held_to`.
- `Error::of` replaces the record, with a special case that keeps `Phase::Dial`.
- `Error::of_dial` overwrites it, and `Error::connected` clears the connect stage.
- `Provenance::{Ordinary, ResponseRead}` exists only to tell our reader's error from someone
  else's `Error` inside an `io::Error`.
- `tests/driver/redirects.rs::driver_an_error_of_another_request_brings_no_evidence` and
  `error/tests.rs::a_route_failure_cannot_assign_another_requests_connection` hold it in place.

The kinds are just as wide. A connector can return `ErrorKind::Decode`, `Json`, `PoolFull` or
`TotalTimeout`. `client/timing.rs` has a branch for the last one ("A connector can return a
TotalTimeout belonging to another call"). `straumr-ws/src/dial.rs`, `From<HttpError> for
DialError`, needs `_ => Connector` to absorb kinds that no dial can produce.

**Wanted:** `ConnectError { stage, kind: ConnectKind, .. }`, with only what a dial can say:
lookup or dial failure, TLS setup, TLS with a named peer, proxy outcomes, timeout, local
failure, unusable route. Forward hooks get it or a smaller `ForwardError`. The client wraps it
once, with evidence that only the client can mint. The scrubbing then has nothing to scrub.

The timeout modifiers belong in the same change. `of_own_limit` and `of_deadline` change
nothing unless the kind is `ConnectTimeout`, and `transport.rs` calls `.of_deadline(..)` on
errors that often are not timeouts. A connector that forgets either gets `Spent = None`, which
quietly means "do not share this failure". Make the owner part of the variant:
`Timeout { stage, limit: Limit::Own | Limit::Caller(Deadline) | Limit::Share }`.

## STR-152 - Kind and reason are chosen separately, and the reason is behind `dyn`

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`Error::with_source(kind, source)` accepts any pair. The relation between them exists only in
doc comments such as "The source says why, an `InvalidRequest`, an `InvalidSetting` or a
`ReservedHeader` for most".

- `ErrorKind::Invalid` can have as its source `InvalidRequest`, `InvalidSetting`,
  `ReservedHeader`, `h1::UsageError` (`session/http1.rs::not_begun`), `h2::conn::SendError`
  (`session/http2.rs`) or a proxy `ConnectError` (`straumr-proxy/src/http.rs::http_error`).
  A caller cannot enumerate them.
- `Decode`, `Resume`, `Json` and `Connect` each have one main reason type (`DecodeError`,
  `ResumeError`, `InvalidJson`, `DialError`) and no accessor. `tls()`, `construction()` and
  `body_failure()` do have one, so the crate has already met the need three times.
- `straumr-proxy/src/pac/script/load.rs::dial` is an in-house consumer that writes the
  `source()?.downcast_ref::<DialError>()` itself, and decides from it whether traffic may go
  past a PAC script.

**Wanted:** `Decode(DecodeError)`, `Resume(ResumeError)`, `Json(InvalidJson)`,
`Invalid(InvalidReason)`, and a dial variant that holds or exposes the `DialError`. Then
`with_source` is for foreign causes only, and `ErrorKind::classification`, `Display` and
`diagnostic()` match on data.

`InvalidRequest` (`reason.rs`) is also too wide. Its 31 variants mix five things:

- builder mistakes (`HeaderName`, `Json`, `PartName`, ...);
- admission (`SchemePolicy`, `TraceBody`, ...);
- connector construction (`EmptySocketPath`, `RelativeSocketPath`, `SocketPathNul`,
  `SocketPathTooLong`, which `socket/connect.rs` returns, so a socket module depends upwards
  on request reasons);
- the environment (`Runtime`, `Clock`);
- a connector's fault (`Route`).

`AdmissionFailure::Request(InvalidRequest)` can thus claim `SocketPathNul`. `RequestPolicy`
produces only eleven of the variants. A caller matching on
`RedirectRefusal::Inadmissible(AdmissionFailure::Request(..))` sees all 31. Split it into
`BuildError`, `AdmissionFailure` (flat, with its own variants), `UnixPathError` and
`ContextError`.

## STR-153 - Whether a body was decoded is not in the response

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`decode::coding` passes a body on undecoded when there is more than one coding, an unknown one
or an unreadable field. The caller learns this only by noticing that `Content-Encoding` is still
there. When it was decoded, `Content-Encoding` and `Content-Length` are removed, so what the
server sent is lost.

`straumr-proxy/src/pac/script/document.rs::fetch` shows the cost. It re-parses
`Content-Encoding` with its own splitter to decide whether the client undid it. That decision
belongs to `decode.rs`, and is now made twice with two parsers (`grammar::list_elements` there,
`split(',')` here).

**Wanted:** `Response::coding: BodyCoding { Identity, Decoded(ContentCoding), Untouched(why) }`,
where `why` distinguishes "decoding off", "a range", "stacked", "unknown" and "unreadable".

Next to it: `ErrorKind::Decode` covers both a broken content coding and `Response::text()`
finding no UTF-8 (`DecodeError::NotUtf8`). The latter is about text, as `decode::report` has to
note when it skips it. It deserves its own reason type.

## STR-154 - A timeout is a `Duration` with a magic value, though a type exists

*Hunter `foundation`; paths relative to `crates/`.*

`straumr_time::Timeout { Off, After(Duration) }` is the right type, with `starting`, `share`,
`decode` and `encode`. No crate outside `straumr-time` uses it (`straumr-ws` has an unrelated private
`Timeout`). In its place:

- **Every public setting is `Duration` with `Duration::MAX` as off.** The decision is then decoded
  at each use: `straumr_time::limit` in `straumr-proxy` (`work.rs`, `resolver/store.rs`,
  `system/winhttp.rs`), `straumr-server` (`lib.rs`, `pace.rs`) and `straumr-ws` (`keepalive.rs`,
  `conn/timers.rs`, `client/request.rs`, `server/policy.rs`, `dial/blocking.rs`), or by hand as
  `every != Duration::MAX` in `straumr-server/src/web/quiet.rs`.
- **Arithmetic is legal and wrong.** `Deadline::left` and `Cutoff::left` return the encoded form,
  and their docs have to warn that a fraction of it is no longer off. `encode` also has to shave
  a nanosecond from a finite `MAX`. `Allowance { all, left }` in `straumr-proxy/src/work.rs` is a
  budget with the same sentinel and its own guarded subtraction.
- **`Option<Duration>` means opposite things.** `Deadline::step` returns `None` for "wait without
  limit". `TimerWait::left` returns `None` for "the time is up, do not wait". Both are the length
  of the next wait, in the same crate. `TimedSocket::set_read_timeout(None)` and `Some(MAX)`
  both mean off, and four comments saying `None means: no limit` mark where the reader has to be told.
- **`NonZeroDuration::MAX` is "off" too**, so `Interval::new(NonZeroDuration)` has to be a third
  wrapper to exclude it.

Fix: make `Timeout` the type of every setting and return value (`impl From<Duration>` treating
the value as finite, and a named `Timeout::Off`). Drop `limit`, `Deadline::left -> Duration` and
`encode` from the public API. The adapters to the system encode at the edge, as `Keepalive`
already does. Replace both `step` and `TimerWait::left` with one
`enum NextWait { Expired, For(Duration), Indefinite }`.

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`Config::{head_timeout, idle_timeout, total_timeout, continue_timeout}`,
`Request::{timeout, head_timeout}` and `DialOptions::{attempt_delay, keepalive}` are bare
`Duration`s with a magic value. `connect_timeout`, `ping_interval`, `ping_timeout` and
`IdlePool::timeout` are `NonZeroDuration`, whose `MAX` is magic too. Off does not mean the same
for each: `ping_interval` off sends no pings, `ping_timeout` off sends one and waits for ever,
`keepalive` off leaves the system's setting.

`straumr_time::Timeout { Off, After(Duration) }` exists, is public, and is used only inside
`straumr-time`, to decode the magic value and to divide a deadline. `straumr-ws` has a second type
of that name in `conn/timers.rs`. Take it in the configuration, plus a non-zero variant. In
`Request` the `Option` then reads "inherit, off, or after" with no convention to remember. The
rule holds for the whole family (`straumr-server` documents the same magic), so change it
everywhere at once.

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`straumr-time` has `Timeout::{Off, After}`, public. By search, no other crate uses it. `DialOptions::{attempt_delay, keepalive}`, `Config`'s times and `NonZeroDuration::MAX` all encode "off" as a magic value, which the documentation has to repeat each time. This is the clearest case of an internal API that is ready and not taken up.

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`TransportConfig`, `Admission`, `HeadTimeouts`, `TcpOptions`, `blocking::Config` and the public
`Stream` trait all say "off" with `Duration::MAX`. `straumr_time::Timeout { Off, After(Duration) }`
exists, with `decode`, `encode` and `starting`, and outside of its own crate I found no user of it.
The server stays with the encoding.

Consequences in this scope:

- `HeadTimeouts::idle: Option<Duration>` has three states in two encodings. `None` means "use the head
  budget", `Some(MAX)` means "off". That should be `IdleBudget::{ WithHead, Own(Timeout) }`.
- `MAX_WAIT` serves as a second sentinel. `Conn::read_unless` tests `self.look != MAX_WAIT` to ask
  "does this clock not keep the system's time", and `Channel::read_within` tests `wait < MAX_WAIT` to
  ask "does the driver want this read back early". Both are facts that a caller had and flattened.
  `clock::look` should return `enum Looks { Never, Every(Duration) }`.
- "A budget of zero expires at once" and "a pause of zero spins" are both `Duration`. Pauses got
  `NonZeroDuration`, except `Admission::accept_retry`. That one is a plain `Duration` between two
  `NonZeroDuration` siblings (`listener_poll_retry`, `worker_retry`), which is why
  `InvalidSetting::NoAcceptRetry`, `Admission::validate`, `accept_pause` and an `expect("validated
  admission")` in `Door::new` exist. Change the field and all four go away.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`straumr_time::Timeout::{Off, After}` exists. `TimedSocket` and `dial::blocking::Stream` store `Option<Duration>`. The server's taken-over `Stream` takes a raw `Duration` with `MAX` as off. `Dialer::with_timeout`, `with_tcp_keepalive` and `with_attempt_delay` use the sentinel. `conn/timers.rs` defines its own `Timeout`. The three blocking streams are alternatives for the same `WebSocket<S>`, yet `set_read_timeout` has two signatures. Use `straumr_time::Timeout` throughout.

## STR-155 - `ClientLimits` is half typed, and the types stop at the pool

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`limits.rs` has newtypes for `OriginCount`, `ConnectionCount`, `PendingDialCount`,
`ReadAheadBytes`, `StreamCount` and the windows. In the same struct `request_fields`,
`url_bytes`, `request_field_bytes`, `h1_response_head_bytes` and `h1_response_fields` are
`usize`: two counts and three sizes that can be swapped silently.
`Config::max_connections_per_host` is a bare `usize` outside `limits`, beside
`limits.connections`, which is typed.

- The newtypes have public fields and check nothing. "At least 1" is a runtime test in
  `Config::derive`. `NonZero` inside `OriginCount`, `ConnectionCount`, `StreamCount` and
  `ReadAheadBytes` removes those rows and their tests.
- `Pool::new` unwraps everything again into `max_origins`, `max_connections_per_host`,
  `max_idle` and `pending`.

## STR-156 - Two `pending` counters that count in opposite directions

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

In `client/pool.rs`, `Pool::pending` and `Origin::pending` are both `Arc<AtomicUsize>`.
`Pool::pending` holds the *remaining* registrations for shared dials: it starts at the limit,
`Waiting::admit` takes one away, `Permit` gives it back. `Origin::pending` holds the dials *under
way*: it starts at zero, `begin_dial` adds one, `PendingDial` takes it away. `idle_room` is a
third of the same type, counting down. Passing the wrong one compiles. A `Permits` type
(`try_take() -> Option<Permit>`) for the two that count down and an `InFlight` type for the other
settle it.

## STR-157 - Offsets and lengths in `resume`

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`download_sized(url, offset, etag, total)`, `upload(url, offset, total, chunk)`,
`probe(url, total)` and `parse_acknowledgement(.., total)` take bare `u64`s. In `upload` the two
are adjacent. The module turns them into a checked `Span` internally and then hands back bare
numbers (`Prefix::next_offset`, `EarliestGap::start`). `CompleteLength(u64)` and a `ByteOffset`
that comes from `Prefix`, from `EarliestGap` or from an explicit constructor would also say
where an offset came from, which is the module's stated rule ("server-confirmed offsets only").

`ResumeError` holds two status types: `UploadStatus(http::StatusCode)` and
`Status(straumr_http_core::Status)`.

## STR-158 - A pinned request is an ordinary request that is checked later

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`resume::{download, upload, probe}` return a `Request` whose fields are all public, so nothing
stops an edit that breaks the pin. The repair is `Download::validate` and `Upload::validate`,
which re-check URL, method, body, redirect policy and three fields at send, plus
`Body::upload_pin: Option<Arc<()>>`, a field on every body used only to recognise one by
address.

A `ResumeRequest` that owns the pinned parts and offers only the safe edits (credentials,
timeouts, extra fields that are not pinned) makes the broken state impossible. The variants
`ResumedDownload` and `ResumedUpload`, both `validate`s and `upload_pin` go.

## STR-159 - `Config::addresses` is a map keyed by a string with rules

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

The key has to be spelled exactly as `Url::host_str` gives it: lower case, `xn--`, brackets, dot.
`config.rs::is_url_host` finds out by parsing a made-up URL. A `HostKey` with a parsing
constructor puts the rule where the mistake is made. `InvalidSetting::rejected_host` and the
port check go with it if the value is a pinned address with a non-zero port.

Under `HttpsOrLoopback`, a pin for `localhost` that is not loopback can be known when the client
is built. It is found per request as `InvalidRequest::PinnedAddress`.

## STR-160 - A URL that HTTP can send is checked four times and never recorded

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

"Is this path and query a valid request target?" is asked in `policy.rs::well_formed` by
`RequestPolicy::check`, again by `RedirectPolicy::next`, again in `session/http2.rs` (where
failure is an invariant) and once more by the HTTP/1 request writer. `OriginHost`, "the validated
endpoint", owns a parsed authority but not a parsed target, so it can hold `/%zz`.

Let `OriginHost::from_url` parse the `OriginForm` and keep it. `session::request_path`,
`well_formed` and the HTTP/2 invariant disappear, and connectors get the guarantee too.

## STR-161 - Smaller axes of the HTTP client

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- `InvalidSetting { id, pin: Option, limit: Option }` is a sum type written as a product.
- `decode::ResponsePlan::select(exact: Option<u64>, automatic: bool, ..)` can be asked for both.
  Pass the plan.
- `RequestPolicy::admit(request, cfg, left_origin: bool)`: an enum `Hop::{First, SameOrigin,
  LeftOrigin}` says it at the call.
- `Dispatch::join` is written out as a match, though the type derives `Ord` "in the order of
  progress" and `join` is `max`.
- `pool::Asked` carries its origin and home, and `Pool::checkout` compares them with its other
  arguments and reports an invariant if they differ. Take origin and home from it instead.
- `Slot::granted()` followed by `Slot::grant() -> Result<Granted>` is a check and an invariant.
  A wait that resolves to `Granted` needs neither.
- `Pool` has four places that look an origin up again and report `Error::invariant()` if it is
  gone. A handle to the origin held by the ticket or the spot would not need the lookup.

## STR-162 - A crate for dialling is hiding inside the HTTP client

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

The features `connector` and `high-level-client` cut `straumr-http` in two. `lib.rs` needs a dozen
compound `cfg` groups and a macro to say so. `error.rs`, `reason.rs`, `shown.rs`, `locks.rs` and
`socket/tuning.rs` are each split down the middle by `cfg(feature = "high-level-client")`.
`Error` itself has a different set of fields per feature.

Users follow the same line. `straumr-ws` and `straumr-proxy` depend on `straumr-http` for
dialling, TLS policy, `Connector` and `DialError`, and need no client for that. The exception is
the fetch of a PAC script, which uses the whole client and is why `BlockingClient::for_pac_script`
is a hidden public function.

**Proposal:** a crate `straumr-dial`, holding `socket`, `tls`, `transport`, `offload`, `clock` and
the connection half of the errors (STR-151). `straumr-http` sits on top with `client`, `session`,
`body`, `decode`, `request`, `resume` and its own `Error`. `straumr-ws` drops its dependency on an
HTTP client, and `straumr-proxy` takes `straumr-http` only for its HTTP connector and PAC.
Dispatch evidence (`Dispatch`, needed by `ForwardExchange`) goes with the forward-proxy contract,
which is about HTTP exchanges. That part of `transport/stream.rs` can live in either crate. I would
put it in `straumr-dial`, so that connectors need only one.

This is the largest move here, and it pays the most: the scrubbing in STR-151, the split types and the
upward edge from `socket/connect.rs` to `InvalidRequest` all come from it.

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`straumr-ws` uses the features `blocking` and `connector`. `straumr-proxy` uses `blocking`, and `connector` for its HTTP side. What they want is `socket`, `tls::TlsPolicy`, `Connector`, `Target`, `Transport`, `OriginHost` and the connect errors. The signs are visible all over:

- `lib.rs` repeats the same `cfg(all(feature = .., any(blocking, tokio)))` over about fifteen modules, plus a macro for the re-exports.
- `tls.rs` says that it lives here only because it loads roots off the executor.
- `ErrorKind` has `Decode`, `Json`, `Resume`, `RequestBody` and the pool kinds in builds that have no client. `error.rs` is laced with `cfg(feature = "high-level-client")`, and `straumr-ws::DialError` sorts HTTP error kinds back into connect outcomes.
- `straumr-proxy` with `pac` needs the client to fetch scripts, and the client is configured with the proxy's connector. The connect layer is what both should share.
- `AsyncIoUnixStream` is here and its Tokio twin is `straumr_time::UnixStream`. Two halves of one type in two crates, one of them a crate about time.
- `offload.rs` (blocking calls with bounded places) and `straumr-proxy/src/work/aside.rs` solve the same problem twice.

**Recommendation: extract `straumr-connect`**, with sockets and both Unix streams, address racing, the one resolver (CON-107), offloading, `TlsPolicy` and roots, `OriginHost`, `Connector`/`Target`/`Transport`, and a `ConnectError` with only connect kinds. `straumr-http` keeps the client, and its `Error` wraps `ConnectError`. `straumr-ws` and `straumr-proxy` stop depending on an HTTP client, except for the proxy's PAC fetch. `straumr-time::{tcp, sockets, unix}` are candidates to move there too, since the server also wants them without the word "time".

This is the largest item, and it makes CON-107, CON-108, CON-110 and CON-113 easy, because each gets an obvious home.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`dial` pulls in `straumr-http` for `Connector`, `Target`, `Duplex`, `DialOptions`, `TlsPolicy`, resolver, socket race and reactor. The feature `connector` keeps the heavy parts out, which shows where the seam is: it is a crate boundary expressed as a feature. Costs visible here:

- `DialError` publicly carries `straumr_http::Error`, and the mapping from `ErrorKind` ends in `_ => Connector`, so a new kind is silently misfiled.
- `UrlError::Connector`, `Protocol::Http1` and `TransportRoute` appear in a crate that wants a byte stream.
- `known()` in `error.rs` has four `cfg` variants to visit each family once.

Extract `straumr-dial` (`socket/`, `transport.rs`, `transport/`, `tls.rs`, the dialling half of `error.rs`). `straumr-http`, `straumr-ws` and `straumr-proxy` depend on it. `straumr-ws` then no longer depends on the HTTP client at all. The other readers' scopes must agree, but from this side the case is clear.

## STR-163 - The pool's scheduler is spread over modules that do not name it

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

One question, "who gets which place, and who may dial", lives in:

- `client/pool.rs`: topology, eviction, host limit;
- `client/gate.rs`: whose turn it is to dial;
- `client/dial.rs`: the dial and its stand-in driver;
- `session/waiting.rs`: offers of free places;
- `session/slots.rs`: the client-wide connection count and its queue;

with `session/order.rs` (the pool's sequence numbers) and the `Site`, `excess_end` and idle permits
in `session/pipe.rs` reaching back into it. A caller can stand in three lists at once: the gate's
`queue`, the table of `Waiting` and the slot `queue`. Seven of the lock classes in `locks.rs`
(`Pool`, `Gate`, `Slots`, `Capacity`, `Waiting`, `Stage`, `Dial`) exist for this, with a ranked order
between them. `Pooled`, `Driven` and `Room` are traits with one real implementation each, made to
stop the compiler's `Send` search from walking the circle of owners.

Each piece is careful. The cost is in the joints: re-looks after every unlock, wakes that "promise
nothing", four stall detectors (CON-100), and comments that explain races between modules. The crate's
rule is sans-IO cores with thin drivers. The protocol engines follow it and the scheduler does not.

**Proposal:** a `Scheduler` without I/O, wakers or futures. Inputs: a caller arrives, is polled or
goes; a dial starts, is ready, ends or fails; a connection's free places change; it retires; time
passes. Outputs: wake this caller, grant this place, start this dial, evict that connection, look
again at this time. One lock per client around it. The driver keeps wakers and futures by id and
carries out the outputs after unlocking. One field per caller says whether it is absent.

What it buys: one waiting list and one order, one stall rule, model tests that run the scheduler
through any interleaving with no runtime, and no trait objects just for `Send`.

What it costs: the pump of each connection would report changes of free places to a client-wide
lock, where today it mostly takes its own. That matters for HTTP/2 with many short streams, so
measure it first. Keeping the per-connection count as an atomic and reporting only when somebody
waits should be enough. The existing tests under `client/pool/tests` and `client/dial/tests.rs` are
a good specification to carry over.

If the rewrite waits, at least move `slots.rs`, `waiting.rs` and `order.rs` to `client/pool/`. They
are the pool's, and `session` only needs to report to them.

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

Connection scheduling lives in `client/{pool, gate, dial}.rs` and in `session/{waiting, slots, order, home}.rs`, plus `Site`, `idle_room`, `excess_end` and `offer` inside `session/pipe.rs::Shared`. So a connection's own state knows idle permits, waiting callers and pool sequence numbers. `session` in turn imports `client::Settings` and body types. The edges run both ways.

The seams that I see:

- `pool/`: topology, gate, dial, slots, waiting, order, and what one connection offers (`Site`)
- `connection/`: engine adapters, exchange, wire state, pump, shutdown
- between them a narrow handle: reserve, free places, leaving, retire

`Room` and `Pooled` are already most of that handle. They were introduced to end the compiler's search for `Send`, not to mark a boundary, but they fall in the right place.

## STR-164 - `session` and `client` depend on each other

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`session.rs` imports `crate::client::Settings`. `client` imports a dozen names from `session`.
`Settings` derefs to the application's whole `Config`, so a connection's pump can read redirects,
pins and the connector. Compilation is also incomplete: the pump takes the compiled `h1` and `h2`,
and the raw timeouts, `h1_read_ahead`, `h2_streams` and `idle_pool`.

Give `session` its own `SessionConfig` with exactly what a connection uses, built by
`Config::derive`. The edge then points one way, and "nothing can change it" holds for all of it.

Nearly every module starts with `use super::*` and the crate root globs `http::header::*`, so none
of these edges shows in the imports. Explicit imports would have made this one obvious.

## STR-165 - Files of the HTTP client with several jobs

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- `body.rs` has the public body, the prepared body, the length check, a pipe to a reader thread with
  its admission service, and multipart forms. Suggested: `body/{content,length,blocking,multipart}.rs`.
  The reader pipe is a second "run foreign blocking code on a thread and bring back result or panic"
  beside `offload::run`. It streams and the other does not, but what happens to a panic, to
  cancellation and to a refused thread should be decided once.
- `client/policy.rs` has admission, content negotiation, replay and redirects. Content negotiation is
  split further: `Plan` offers a coding, `Sent::decode` judges the status, `ResponsePlan::select`
  picks, `Download::length` refuses a coding. Move `Plan` to `decode/negotiation.rs`, with one object
  from offer to opened body.
- `client/config.rs` has the policy enums, the settings and the compilation into protocol limits.
- `limits.rs` has public units, public settings, defaults and private buffer sizes. The pool's tuning
  (`OFFER_TIME`, `HANDOVER_TIME`, `KNOWN_PATHS`, `KNOWN_PATH_BYTES`) and the pump's (`FAREWELL_*`,
  `PUMP_STEPS_PER_POLL`, `SHUTDOWN_STEPS`) are in `socket/tuning.rs`, behind the `cfg` of the client
  they belong to, while the pool's `EXCESS_TIME` is in `limits.rs`. Put each beside its user.
- `resume.rs` is generic for downloads. `parse_acknowledgement` is Google Drive's protocol and
  `next_expected` reads Microsoft Graph's `nextExpectedRanges` out of a `serde_json::Value`. Provider
  formats do not belong in the HTTP client. Keep the generic span and move those to an example or a
  crate of their own.
- `error/client.rs` also holds `InvariantSite` and `RequestBodyFailure`. With STR-151 and BUG-062 the file
  shrinks to evidence.

## STR-166 - Two parallel request interfaces

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`Request` has fallible steps and `RequestBuilder` repeats ten of them without failing, then offers
`edit` for whatever was not repeated (`expect_continue`, `head_timeout`, `replay`, `redirects`,
`decoded_limit`, `never_index_target`). Every new request setting has to be decided three times:
field, step, builder. Also `Request::headers` is both a public field and a method.

Since compatibility is free, make the builder the one way to build, with every setting, and `Request`
the finished value with accessors. That is also what STR-158 needs.

## STR-167 - Tests of the HTTP client

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- The unit tests of the pool and the dial are `cfg(feature = "tokio")`. The blocking driver has no
  attendant and other timing, and its scheduling is only covered end to end. A scheduler without a
  runtime (STR-163) removes the difference.
- `tests/driver.rs` is a harness and a bag. `driver_policy` alone checks `Retry-After`, Graph offsets,
  resume validators, multipart names, a refused dial and reserved headers. The two resolver tests there
  belong with the socket tests. `tests/driver/redirects.rs` holds two tests about forward proxies and
  one about foreign evidence.
- The HTTP/2 `frame` helper is written out in `tests/{driver,protocols,replay,retired}.rs`. The copies
  are harmless. They do show that a scripted HTTP/2 peer is missing from the test crates, where there is
  one for HTTP/1.
- Several unit tests sit as bare `#[test]` functions between production items (`client.rs`,
  `client/history.rs`, `client/timing.rs`, `body/budget.rs`, `request.rs`, `error/client.rs`).
- Every file that sets a diagnostics observer needs its own binary, because the observer is
  process-wide. `straumr_diagnostics::gather` is per thread. If a client could be given an observer,
  those binaries would fold into `driver`, and applications with two clients would gain as well.

## STR-168 - Uploads from memory are copied once too often

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**Uploads from memory are copied once too often.** `Body::bytes` takes `Into<Vec<u8>>` and stores an
`Arc<[u8]>`. The conversion from `Vec<u8>` allocates and copies the whole body, so a large upload
exists twice for a moment. `bytes::Bytes` is already a dependency and a public re-export of this
crate. `Source::Bytes(Bytes)` takes a `Vec` without copying, clones cheaply for replay, and lets
`Body::bytes` accept a `Bytes` as it is.

## STR-169 - A followed redirect usually costs an HTTP/1.1 connection

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**A followed redirect usually costs an HTTP/1.1 connection if its body is still coming.** `follow`
drops the reader. If the exchange is not over by then, `Hold::drop` cancels it and the engine's
`RESET` retires the connection. The next hop to the same origin dials again, with a TLS handshake.
Reading on for a small, bounded amount when the declared length is short would keep it. Redirects
whose body came with the head are not affected.

## STR-170 - Plain bodies yield for no reason

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**Plain bodies yield for no reason.** `decode::Bounded` returns `Pending` after every sixteen polls
and wakes itself. That exists so that a decoder cannot spin without output, yet `ResponsePlan::open`
puts it around every body except an exact range. `Reading::poll` then also polls the total timeout's
alarm, which can arm a timer. Count bytes for all bodies and yield only below a decoder.

## STR-171 - A queue that is full looks like a full disk

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**A queue that is full looks like a full disk.** `PoolFull` and every `Limit` become
`io::ErrorKind::QuotaExceeded`, as `Places` does. An application that copies a response to a file and
looks at the kind alone cannot tell the two apart. The payload can, so this is a remark about the
choice of kind.

## STR-172 - `Driver::clock` panics and `try_clock` does not

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**`Driver::clock` panics and `try_clock` does not.** The panicking one is the one that
`Client::send_within` recommends. `Client` itself uses the fallible path.

## STR-173 - A deadline that cuts a lookup or dial short does not say what it interrupted

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`DialError::Expired` carries nothing. What was waited on travels beside it through a callback, `DialWaitObserver`, sometimes from another thread. Each consumer rebuilds the answer:

- `transport.rs::lookup_wait` keeps an `AtomicBool`, filters late events with its own look at the clock, then builds `DialError::Local(io::Error(TimedOut, TransportFailure::LookupPending))` under `ErrorKind::ConnectTimeout`. A caller has to unwrap three layers to branch on it (the test in `socket/dns.rs` shows how).
- `straumr-proxy` has a parallel vocabulary for the same facts: `News`, `Phase`, `Coverage`, `Report`, `Term`, `WaitSink`.
- `Target::dial` passes a default observer to the connect step, so there the information is dropped.

So the direct connector can say "still waiting for a local lookup permit", and the same timeout through a proxy cannot.

Proposal: `DialError::Expired { waiting: DialWait }`, filled in by `resolve_until` and by `race` under `Window::Complete`. Keep the observer for the proxy, which needs the running commentary. `DialWait::Peer { all_tried: bool }` should become the enum that the proxy already has (`Coverage::{Partial, All}`).

## STR-174 - Validated addresses are unwrapped at each boundary

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`socket::Addresses` proves "nonempty, at most 256, no zero port, no duplicates". `DialContext::resolve` builds one and returns `into_vec()`. `DialContext::dial` and `start_attempts` take a `Vec` and validate again. `straumr-proxy`'s own `Addresses` wraps the public one, unwraps it, and hands a `Vec` to `start_attempts`, which validates a third time. Let `resolve` return `Addresses` and the dial functions take it. A pinned `SocketAddr` becomes an `Addresses` once, in the configuration.

## STR-175 - Several `DialError` values lose where they came from

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- `Local(QuotaExceeded)` without a `Step` means "the resolver gave more than 256 addresses". With `Step { LookupAdmission }` it means "the lookup queue is full". One is a property of the name, the other of this process.
- `Local(InvalidInput)` is a zero port or, in the proxy, a network misuse. That is a caller's mistake, filed with exhausted sockets.
- `Silent` is documented as "the system gave up waiting" (or a custom resolver did). `race.rs` also makes one, with an invented `TimedOut`, when *we* drop the oldest attempt to stay within eight live ones. An operator cannot tell the kernel's verdict from our own scheduling.

A typed cause inside `Local` and `Silent` (`System(Step)`, `TooManyAddresses`, `QueueFull`, `Retired`, ...) would settle all three.

## STR-176 - `TlsPolicy` failures are marker structs inside `io::Error`

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`PolicyBesideFactory`, `TlsDisabled`, `WrongServerName`, `UnofferedProtocol`, `straumr_tls::tls::ConfigError` and `RootsError` all leave `tls.rs` as `io::Error`, most of them with kind `InvalidInput`, and all become `ErrorKind::TlsSetup`. A caller that wants to know "TLS is switched off here" or "the roots are missing" has to downcast against an open list of types. One `TlsSetupError` enum replaces the four markers and wraps the other two.

`Source::Conflict` is an error state stored in a policy, because `with_client_policy` can be called on a factory policy. The builder methods each have to remember to do nothing for `Disabled | Conflict`. If `custom` returned a separate builder without `with_client_policy`, neither the state nor `PolicyBesideFactory` would exist.

## STR-177 - A diagnostics enum is the retirement state

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`ConnState::{SingleUse, Draining}` holds `straumr_diagnostics::HttpRetirement`, so what may retire a connection is defined by the logging crate. `Draining(None)` means "a failure, to be told later", explained only in a comment, and `fail(reason: Option<..>, .., settle: bool)` and `drain(impl Into<Option<..>>)` carry that convention around. A local `enum Ending { Reason(Retirement), Failure }` with one mapping to diagnostics would do.

## STR-178 - `Engine` is two interfaces

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

Of the 28 methods that are not test-only:

- **HTTP/1 only (12):** `serial`, `input_credit`, `committed`, `poll_ready`, `prepared`, `forget`, `head_waits`, `stop_upload`, `response_end`, `before_write`, `write_failed`, `let_go`
- **HTTP/2 only (7):** `stream`, `can_begin`, `release`, `goaway`, `tick`, `overdue`, `farewell`
- **Both (9):** `limit`, `begin_prepared`, `send`, `reset`, `feed`, `receiving`, `poll`, `output`, `consume`

`serial()` returns a constant per engine and is really a type-level fact. `Session` and `pump` branch on it in six places: `poll_next`, `begin_next`, `before_write`, `withdrawn`, `io_progress`, and the "is the wire clear" rule.

Much of the HTTP/1 half exists only for a forward proxy's login turn: `JobId`, `Ready::Only`, `Queued`, `Capacity::queued`, `Job<N>`, `tidy`, `poll_next`, `forget`. It reaches into the generic admission queue, though it can apply to one kind of connection.

Better: a serial connection and a multiplexed one as two drivers over shared parts (`Exchange`, `WriteSpan`, delivery, the wire state of CON-109), with the forward proxy as a component of the serial one. The rules "no request before a read finds nothing", "take back an unsent head" and "each request asks the proxy" would then sit in the one type they are about.

## STR-179 - The session core does I/O

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

The protocol cores are sans-IO. The layer above them is not. `pump` interleaves reading, clock readings, verdicts, admission, uploads, writing and flushing in one 170-line closure whose order is the subject of most of its comments.

The test harness shows the cost. `session/tests.rs::Wired::step` calls `uploads`, `x.written` and `wire.consume` itself. That is a second, simpler version of `Session::written`, which also handles `departed`, `backlog` and `io_progress`. Tests through it check the copy's order and not the pump's. Production code also carries test-only entrances for this: `Engine::begin`, `Session::take`, `Prepared::for_engine`, `Reservation::start`.

Better: a session that takes `Read(result)`, `Wrote(result)`, `Flushed(result)`, `Time(now)` and answers with the next action and deadline. The pump shrinks to a loop that carries out actions, the tests drive the real steps, and the fuzzers get a target without a fake stream.

## STR-180 - Files of the HTTP transport that do several jobs

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- **`session.rs`** (1,688 lines): upload and exchange bookkeeping, the engine trait, session state, spawning, drop order, the pump. Split into `exchange.rs`, `engine.rs`, `state.rs`, `pump.rs`.
- **`session/pipe.rs`** (1,092 lines): not a pipe. It is admission, retirement, places and leases, last words, the deferred-drop bin and the job queue. The pipe is `pipe/buffer.rs`. Rename it `admission` and move `Bin` and `LastWord` out.
- **`socket/tuning.rs`**: also holds the pool's turn times, remembered paths, pump steps, farewell limits and the number of root loads. `limits.rs` holds the client's other bounds and the function `refill`. Constants should sit with their owner.
- **`transport.rs`**: connectors, the deadline wrapper, and tests of its submodules.

## STR-181 - Drop order as an unwritten interface

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

"The stream goes before the login turn is released" is kept by the field order of `Transport`, by the tuple in `Pump::drop`, by the order of a destructuring pattern in `straumr-ws::Dialer::establish`, and by field order in `client/dial.rs::Job` and `Dialed`. Each has a comment and none is checked. `TransportParts` gives the guarantee away as soon as somebody takes it apart. If the forwarder's turn were owned by the stream wrapper, one `Drop` would do it. With the route check of BUG-064, `straumr-ws` would never hold a forwarding route at all.

## STR-182 - Test layout of the HTTP transport

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- `transport.rs::policy_tests` tests `OriginHost` (that is `transport/endpoint.rs`) and ALPN selection (`transport/negotiation.rs`).
- `socket/connect.rs` tests `DialError` classification and its `source()`, which belong to `socket/failure.rs`.
- `tls.rs` contains a full handshake test of issuer policy, whose rule is `straumr-tls`'s.
- `session/tests/shutdown.rs` holds the forward proxy's turn tests, about a third of the file by its test names. They have nothing to do with shutdown.
- `straumr-time` tests the Tokio Unix stream and `socket/unix.rs` tests its twin with near-identical cases. One shared suite over both would show if they drift.

## STR-183 - Smaller observations on the HTTP transport

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- **Two meanings of `of_dial`.** `ErrorKind::of_dial` classifies a `DialError`, `Error::of_dial` attaches a connection number. Both are used in the same flows.
- **Redundant state in `session/waiting.rs`.** `Table::offers` is keyed by `WaiterId`, and each `Offer` stores the same id again. `take` and `withdraw` scan the values where a lookup by key would do.

- **Reactor types in the public API.** `Socket::Tokio(Compat<TcpStream>)` is a public variant, so `tokio-util` is part of the public contract. An opaque struct with `into_std` would cover the uses I saw.
- **`TransportFailure::UnexpectedAlpn` looks unreachable** through `TlsPolicy`, which already refuses a factory that offers more than was asked. It is a sound last check, but a caller will not see it.
- **`TlsPeer::PacServer`** is a value that no transport may declare, says its own comment. The `Security` type of BUG-064 removes the need for the warning there.

## STR-184 - Control flow of the server travels as `io::Error`

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

Inside the crate, these are ordinary outcomes of a wait or a transfer, but they travel as payloads of
an `io::Error` and are recovered by downcast:

| Outcome | Marker | Recovered by |
|---|---|---|
| A budget of the driver ran out | `time::Expired` | `time::is_expired`, `exchange::phase_timeout` |
| The TLS wire ran out of time | `tls::stream::WireTimeout` | `wire_timeout`, `handshake_error` |
| The server ended the wait | `failure::CutShort` | `failure::cut_short`, `Failed::cut_short` |
| The connection is over | `Cancelled` | `time::cancelled`, `Failed::callback`, `FailureCause::wire` |
| Shared with another holder | `failure::Kept` | `unshared` |
| Ended for good by a timeout | `Over` in `straumr-time` | `straumr_time::ended_by` |

The cost is visible:

- `time.rs` opens with a table that explains when to use which marker.
- `time::of_stream` exists only because an application's stream could hand the driver's own marker
  back to it. A marker in a public error type can be forged, so it has to be laundered on entry.
- `Conn::attempt`, `Conn::blame`, `Conn::late`, `Conn::settle` and `failure::stands` rebuild from an
  error what the caller knew at the point where it returned.
- Correctness depends on how deep each function looks. `time::cancelled` looks through `Kept` and one
  TLS stream. `Failed::callback` looks at the direct payload only. `web/runtime.rs::hooked` adds the
  TLS look in front of `callback`. Those are three answers to "is this our own cancellation".
- `exchange::phase_timeout` is a second name for `time::is_expired`, and both are called directly.
- `Failed::departure` restates the `ErrorKind` of `Cancelled::InputEnded` and `Cancelled::PeerReset`
  that `impl From<Cancelled> for io::Error` already chooses.

Recommendation, a rewrite of the internal I/O seam: let the internal operations return

```rust
enum Halt {
    Again,                 // WouldBlock, Interrupted
    Budget(Budget),        // which budget: head, idle, body, write, linger, handshake
    CalledBack,            // CutShort
    Over(Cancelled),
    Lost(io::Error),       // what the system, TLS or the application's stream said
}
```

and convert at two boundaries only: where an application's `Stream` or a socket returns an error (it
can only become `Again` or `Lost`), and where an error is handed to the application
(`for_application`). `of_stream`, `settle`'s laundering, `WireTimeout`, `phase_timeout`, `late` and
most of `blame` go away. `Exchange::after_read` becomes a `match`. "May this be answered with a 408" is
then a variant and no property of an error value.

The hard part is TLS, since `straumr_tls::TlsStream<Wire>` wants `Read` and `Write`. `Wire` can keep
the typed reason in a field beside the stream (`last: Option<Halt>`), which `Channel` takes after each
call. That removes the round trip through the error there too.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Wire::read`, `idle_read`, `Link::poll_read` and `Socket::try_read` return `io::Result<usize>`. The
drivers need to tell apart at least six outcomes: bytes, end of input, the time for this wait is up
(may be answered with 408), the server cut the wait short (`CutShort`, needs a goodbye), the
connection is over (`Cancelled`), and the stream has failed. Four of them are encoded as payloads of
`io::Error` and recovered by `time::is_expired`, `failure::cut_short`, `time::cancelled` and
`failure::stands`.

What this costs today:

- `time::of_stream` exists to neutralise an error of a stream that carries *another* connection's
  mark. The signal is in-band and forgeable, and safety depends on every stream error passing
  through that function (`Conn::blame`, `runtime::Inlet::poll_stream`).
- `runtime` has `type Input = io::Result<io::Result<usize>>`, whose meaning is which *layer* of the
  nesting an error is in.
- `failure::settle` and `runtime::Socket::settle` each rebuild "did the server end this" from the
  error and the state (CON-116).

Make it an enum inside the crate, for example
`enum Ended { Eof, Late, CutShort, Over(Cancelled), Stream(io::Error) }` with
`Result<NonZeroUsize, Ended>`. Convert to `io::Error` only where an application gets it.
`Exchange::after_read` and `UploadPump::failed` then become exhaustive matches, and zero stops
meaning two things. This reaches below the web layer (`src/time.rs`, `src/failure.rs`,
`src/exchange/upload.rs`), and it is worth it there too.

## STR-185 - Numbers of connections, listeners, streams and their like are bare integers

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`ContextInfo` (`request.rs`) has `id: u64` and `listener: usize`. `Request::stream_id` gives `Option<u32>`.
The same three, with `peer`, are repeated field by field in:

- `Whose` in `src/events.rs`
- most `ListenerEvent` variants (`Rejected`, `Failure`, `Panicked`, `LingerLimit`, `Refused`,
  `PollRegistrationFailed`, `TaskPanicked` and others)
- `Door`, the admission `Places`, `park.rs`, and the public field `listener` of both servers

`straumr_diagnostics::ConnectionId` already exists: opaque, non-zero, with `next()`.
`next_connection_id()` in `src/events.rs` takes one, flattens it with `.get()`, and every reporter rebuilds
it with `ConnectionId::inherited(id)`. **Zero means "no connection"**, which only a comment says. The cost
reaches applications: every WebSocket example writes `core::num::NonZeroU64::new(req.info().id)`. That is
in three examples in `reply.rs`, in `examples/async_server.rs`, and throughout the tests.

Proposal:

- `ContextInfo::id: Option<ConnectionId>`, with the type re-exported. `straumr-ws` takes the same type, and
  the conversion disappears from every handler.
- `ListenerId(usize)`, minted by the servers. Per-listener trust hangs on this number (the documentation
  of `ContextInfo::listener` says so), so mixing it up with another `usize` is a security mistake.
- `StreamId` from http-core instead of `u32`.
- One struct `Coordinates { connection, listener, peer, stream }` inside `ContextInfo`, `Whose` and each
  event variant. `ContextInfo::whose`, `Request::whose` and the long struct literals in `Whose::*` then
  mostly vanish.

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`straumr_diagnostics::ConnectionId` is a non-zero newtype with the right semantics: "Zero means the
caller has none". The server unwraps it in `events::next_connection_id() -> u64` and wraps it again
with `ConnectionId::inherited(id)` in `ListenerEvent::diagnostic`, `EventSink::accepted`,
`EventSink::evicted`, `Whose::connection` and `App::request_timeout`. `straumr-ws` wants a
`NonZeroU64`, so `examples/async_server.rs` writes `NonZeroU64::new(req.info().id)`. That makes three
spellings of one number, with zero as an undocumented hazard in the first.

The listener number is a bare `usize` beside it, and the pair is passed as a tuple:
`Hall::enter((id, listener): (u64, usize), ..)`, `Seat::alone(whose: (u64, usize), ..)`,
`Held::alone((u64, usize), ..)`. On a 64-bit target only the order keeps them apart. `admission/door.rs`
already has a newtype, `Position`, for the index of a listener, because index and number were easy to
confuse. The number needs one for the same reason.

The same coordinates are restated in `Victim`, `Origin` plus `Arrival::id`, `Fresh`, `Whose`,
`ConnectionInfo`, `web::ContextInfo`, `web::park::Key`, `ServerConnection`, and field by field in eight
variants of `ListenerEvent`. `id` in the poller is a third integer next to the `token` of a watch.

Introduce `ListenerNumber(usize)`, use `ConnectionId` throughout, and one
`ConnectionRef { id: Option<ConnectionId>, listener: ListenerNumber, peer: Peer }`. The events carry a
`ConnectionRef` and, where it applies, a stream id. `stream: Option<u32>` should be the engine's
stream id type.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- **Connection id.** `straumr_diagnostics::ConnectionId` exists, and `straumr-http` and `straumr-ws`
  use it. This crate mints one in `events::next_connection_id` and at once turns it into `u64`.
  From there it is `Whose::id`, `ContextInfo::id`, `ListenerEvent`'s `id`, `Seat::id`, `Victim::id`,
  `park::Key::id`, `Notify::key`, `Call::key` and `Due::Parked(u64)`. It becomes a `ConnectionId`
  again through `ConnectionId::inherited(id)` in at least six places. Zero means "none", which no
  signature says. Carry `ConnectionId`, and `Option<ConnectionId>` where a caller's own connection
  may have none.
- **Watch tokens.** `park::Watches` maps a token (`u64`) to a key (`u64`). `Sys::add` and `delete`
  call the token `key`, `Sys::wait` fills `keys: &mut Vec<u64>` with tokens, and `Poller::ready`
  takes `token: u64`. Swapping the two compiles and would run the wrong connection. Add
  `WatchToken(u64)`, with the value reserved for the bell unrepresentable. `kqueue::narrow` and the
  `usize::MAX as u64` in `Poller::park` then become one constructor.
- **`(u64, usize)`** for "connection and listener" is a bare tuple in `Held::alone`, `Hall::enter`
  and `Seat::alone`, although `park::Key` is exactly that type. Listener numbers are `usize`
  everywhere, beside `Position`, which was made a type to keep it from being confused with them.
- **HTTP/2 streams.** `StreamId` comes from the engine and is turned into `u32` for
  `Conn::streams`, `Bell`, `Mail::stream`, `turns`, `Queue` and `Stream::next`. `Queue` uses zero as
  "none". `Option<StreamId>` costs little, and the linked list inside a map would be clearer as a
  small type of its own (STR-206).

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`straumr_diagnostics::ConnectionId` is non-zero and opaque. In this scope it is erased and re-minted:

- `Connection::id() -> u64`, `ServerHandshake::connection() -> u64`, `Writer::connection() -> u64`
- `Report::send(u64)`, where `0` means "none", then `ConnectionId::inherited` to get it back
- `AcceptPolicy::upgrade(head, Option<NonZeroU64>)`, called with `NonZeroU64::new(req.info().id)`

`Report::event` contains a release-mode `assert!` that only `EntropyUnavailable` may be sent with `0`. A diagnostic can
thus panic a connection if a site ever gets it wrong. Make `send` take `ConnectionId`, and give the entropy report without
a connection its own function. Carry `ConnectionId` through the public API and straumr-server's `RequestInfo` too.

*Hunter `foundation`; paths relative to `crates/`.*

In `straumr-diagnostics/src/event.rs` and its neighbours:

| Place | Now | Exists or needed |
|---|---|---|
| `HttpGoAway::code` | `u32` | `H2ErrorCode`, used by `HttpRetiredProtocol::Http2` for the same number |
| `TlsCertificateRejected::index`, `TlsPathRejected::child_index`, `TlsCrlSkipped::child_index`, `TlsStapleSkipped::child_index`, `TlsSystemDetail::*::index` | `usize` | `ChainIndex`, used by `TlsPeerRefused` |
| `TlsStapleSkipped::index` | `usize` beside `child_index: usize` and `issuer: Option<usize>` | `OcspIndex`. These three swap silently |
| `issuer` in three TLS events | `usize` | an `IssuerIndex` of the search |
| `DiscoveryCause::Status` | `u16` | `HttpStatusCode`, used by `ProxyRouteFailure::HttpRefusal` |
| `ProxyRouteFailure::Socks4Refusal(u8)`, `Socks5Refusal(u8)` | bare codes | `Socks4Reply`, `Socks5Reply`, unreachable because they live in `straumr-time` (STR-321) |
| `listener: usize` in all server events | `usize` beside other counts | `ListenerId` |
| `stream: Option<u32>` | `u32` | an HTTP/2 stream id |
| `generation` in `ProxyDiscovery` and in `ServerIdentityAges`, `binding`, `race`, `HelperInvocation::number` | `NonZeroU64` for five separate namespaces | `ids.rs` has the `numbers!` macro for exactly this. Four of these are minted by calling `allocate` on a private static in another crate (`straumr-http/src/socket/race.rs`, `straumr-proxy/src/pac/mod.rs`, `straumr-server/src/tls/aging.rs`, `web/local.rs`) |
| `ServerIdentityAges::{not_before, not_after}` | two `i128` seconds | a point in Unix time (STR-316) |
| `KeyLog(usize)`, `TlsKeyLogFailed::sink` | `usize` | a `KeyLogId` |
| `HttpPortRejected::{attempt, port_attempt}`, `HttpAlternateAddress::attempt` | `usize`, one-based | a one-based `Attempt(NonZeroUsize)`. Other positions here are zero-based |

`ConnectionId` stops at the edge of the event crate. `straumr-ws/src/reports.rs` passes a
`connection: u64` in which zero means none, converts it back in `Report::event`, and holds the
one legal zero case with an `assert!` that can panic inside error reporting. The server's
`next_connection_id() -> u64` and the `id: u64` of every `ListenerEvent` do the same. Carry
`Option<ConnectionId>` from the accept on.

`ConnectionId::inherited(u64)` is also open to any caller, while `ClientConnection::id` promises
"No other connection of the process has it". An application that numbers its own connections from
one breaks that. The provenance is known at the constructor and then lost. Either take the id only
from `ConnectionId::next`, or keep "assigned here" and "given by the application" apart.

## STR-186 - Two durations and hidden methods in `blocking::Stream`

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`read_within(&mut self, buf, wait: Duration, left: Duration)` takes two durations of different
meaning in a row. A swap compiles, and shows only as a TLS record cut short. The trait also has the
`#[doc(hidden)]` methods `end_at` and `steps`. They matter: `end_at` keeps a TLS stream on the
driver's clock, and `steps` says whether a write may be cut into slices. A wrapper that an
application puts around `Socket` or `tls::Stream` cannot know that it has to forward them, and
silently loses both.

Pass one value, `Bounds { wait: Timeout, end: Deadline, clock: &Arc<dyn Clock> }`, to every
operation, and make "a cut write breaks me" a visible, documented associated constant or method.

## STR-187 - Booleans of the server that carry a decision

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `Slot::transition(reading_head: bool)` picks between `Seat::begin_head` and `Seat::claim`, which
  have good names. `Conn::reads_head(bool)` and the web wire's `head(bool)` repeat it. Use the two verbs, or
  `Stage`.
- `Endpoint::wake(force: bool)`, `Security::wake(force)` and `Entry::wake(force)` flatten
  `admission::Why { Stop, Evict, Cut }` one step after it was made. They return `bool` for "both sides
  are shut now", which `Entry::shut` accumulates. An `enum Shut { Read, Both, Nothing }` would say it.
- `Seat::reading(..) -> (bool, bool)`. Callers take `.0` or `.1`.
- `Entry::polite: bool` is "who says goodbye when the place is wanted".
- `ListenerEvent::Stopping { forced: bool }`, and `News { stopping, forced }` behind it.
- `ContentError::Json { malformed: bool, .. }` and `Path { malformed: bool }`: "malformed" and "not
  what was expected" are two variants.
- `ExchangeConfig::route_unknown_expectations: bool` is a policy with two names, refuse or route.

## STR-188 - States of the server that cannot occur but can be written

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `DrainReport { reason, survivors }`: `Clean` with survivors is constructible, and one test asserts
  the pair by hand. `enum Drained { Clean, Expired { survivors }, Forced { survivors } }`.
- `Endpoint::Tcp(Arc<TcpStream>, Security)`: see STR-194. `tls::stream::Stream::call` builds a TLS
  connection's endpoint with `Security::Plain` and the comment "It is only waited for".
- `Slot::tcp() -> Option<..>`: `Transport::open` answers `ErrorKind::Unsupported` for TLS over a Unix
  socket. The listener types already rule that out, and the slot forgets it.
- `BodyError::MultipartLimit { part: usize }` and `ContentError::Multipart { part: usize }` are
  "one-based, or zero before the first delimiter". `JsonPosition::column` has a zero of its own.
- `stub::Reply` has `response`, `chunks`, `cut_off` and `hand_off` side by side, so a buffered body and
  chunks, or a tunnel with a cut-off, can be combined. `BodyPlan` decides later which is ignored.

## STR-189 - Failures of the server that reach a caller as prose

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `tls::Identity::{from_pem, from_der, self_signed}`, `tls::Acceptor::{new, private, with_config,
  set_identity}` and `ReplaceError::Invalid(io::Error)` are pure functions of their input, and return
  `io::Error`. The caller has to try `IdentityError::of`, `InvalidSetting::of`, and a downcast to
  `straumr_tls::tls::ConfigError` or `GenerationError`, which has no `of`. One `AcceptorError` enum
  with these as variants gives a branch.
- `InvalidSetting::{Http2Off, Http2Unsupported}` are not settings. They are the outcome of one
  handshake met by a driver that does not speak what was agreed. `Info::new` can return
  `InvalidSetting::UnknownProtocol` for what a peer negotiated. See CON-118.
- `WakeError::operation() -> &'static str` ("open eventfd", "bind TCP wake sockets on ..") is an enum
  written as text. `ListenerOperation` shows how the crate does this elsewhere.
- `stub::Stub::from_listener` refuses an address that is not loopback with a bare
  `ErrorKind::InvalidInput`, without a payload. Every other refused setting has `InvalidSetting`.
- `stub::Unmatched::method: &'static str` with "extension" for anything else.
- `ListenerEvent::Failure { phase: Head, cause: Timeout }` is what an idle keep-alive connection gives
  when its idle time is over, on HTTP/1.1 (`Exchange::decide`) and on HTTP/2 (`head_timeout` in
  `web/h2.rs`). The conformance table expects it, so it is deliberate. But with
  `ExchangeConfig::streaming()` this is the ordinary end of every quiet client, and an operator cannot
  tell it from a peer that stalls in the middle of a head, which is an attack signature. `Exchange`
  knows which one it is (`self.idle`), and `HeadErrors::response` works it out again from
  `conn.progress()`. Split `HeadFailure::Timeout` into `Idle` and `Late`, and carry that to the event,
  or do not report the first as a failure at all.

## STR-190 - The server's core and its web layer depend on each other

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

Lines with a `feature = "web"` gate in modules that are meant to be below the web layer:

| Module | Gates |
|---|---|
| `failure.rs` | 56 |
| `events.rs` | 27 |
| `blocking/listener.rs` | 21 |
| `blocking/transport.rs` | 19 |
| `exchange.rs` | 18, one of them on all of `UploadState` |
| `threads.rs`, `locks.rs` | 17 each |
| `exchange/upload.rs`, `tls/stream.rs` | 10 each |

They are more than conditional compilation. The core names web types: `crate::web::outbox::Outbox` in
`blocking/transport.rs` and `tls/stream.rs`, `web::quiet::Patience`, `web::OnDisconnect`,
`web::ahead::Ahead` and `web::Config` in `blocking/transport.rs`, `web::Refusal` in `events.rs`,
`web::Http2` in `exchange.rs`, and about fifteen error types in the `ours!` table of `failure.rs`. So
neither layer can be read, tested or changed alone, and a build without `web` is a different program
from the one that is mostly tested.

What to move:

1. **`blocking::transport::Socket<S>`** and its `impl Socket<Transport>`, about 170 lines, is the web
   drivers' wire. It is gated on `web` as a whole. It shares its name with the public
   `blocking::Socket`, and `web/drive.rs` and `web/blocking.rs` import the private one. Move it to
   `web/` and call it `Link`, which is what `web/blocking.rs` calls its variables.
2. **`exchange::UploadState`** with `Writing`, `Reading`, `UploadFailure`, `Waiting` and `UploadFlow`,
   and its unit tests, is some 700 of the 1170 lines of `exchange.rs`, and all of it is `web` only.
   It is also several things in one: the flow of an upload, the loss of the exchange, the workers of
   the *reply*, and whether a refusal was told. `Whose::exchange` carries it under yet another name.
   Move it to `web/exchange/` and split it: `UploadFlow`, `Loss` with its readers, and a `once` for the
   refusal.
3. **Queued output.** The outbox of a parked session is known in three places: `Transport::Queued`,
   `tls::stream::Wire::outbox`, and the `outbox` field of `web::blocking::Stream`. `Wire` branches on it
   in `read`, `write`, `flush` and `shut`, and `Channel::try_read` once more. The seam is "where do
   output bytes go". Give the core a small trait, `Outlet { push, check, finish, now }`, with the bare
   socket as one implementation and the outbox as the web's. `Transport` then loses a variant and
   `Wire` its branches.
4. **Body error vocabulary.** `BodyError`, `ContentError`, `FieldError`, `BodyFormat`, `Format`,
   `DeclarationError`, `JsonPosition`, `MultipartLimit` and `MultipartProblem` are compiled and
   exported without `web`, where the callback server can produce `Timeout`, `TooLarge`, `Peer` and `Io`
   alone. A callback user has to handle multipart limits. Give the core `CollectError` with what
   collection can say, and let `web::BodyError` wrap it.
5. **`ours!`** in `failure.rs`. A central list is right for `Debug` that must quote nobody, but the
   core should hold its own list and take the web's as a second one, the way `known` already composes
   `straumr_http_core::known` and `straumr_tls::known`.

In the end state `web` is a crate, `straumr-server` the core below it with admission, transports,
callback server and TLS, and the stub a user of that core. I would go that far: the features `json`, `form`,
`multipart`, `extract`, `files` and `compression` all belong to the upper half already, and a crate
edge is the only thing that keeps the direction. Until then a source check that core modules do not
name `crate::web` would stop it from growing.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`src/blocking/` is described as below the web layer, and is not:

- `blocking/transport.rs` has `Socket<S>`, a type for the web layer alone, with fields of the types
  `web::quiet::Patience`, `web::OnDisconnect` and `web::ahead::Ahead`. Half of its methods are in
  `web/drive.rs` and `web/blocking.rs`.
- `Transport::Queued` holds an `Arc<web::outbox::Outbox>`, and `tls/stream.rs` knows it too.
- `blocking/listener.rs` has `Entry::polite`, `on_stop` and `on_evict` for the sake of the poller.
- The generic `drive.rs` imports `blocking::transport::{Conn, Life, Socket}` and
  `runtime::Ends`, so it knows both of its drivers.
- `runtime.rs` calls `crate::blocking::endpoint::first`, which is only a re-export of
  `straumr_time::sockets::first`.

`park.rs` and `outbox.rs` contain nothing of HTTP or of the web layer. They are the poller and the
output queue of blocking connections. Move them, and `Exec` with `asks.rs`, down into
`src/blocking/`. Move `Socket<S>` up into `web/`. Let `Transport` take a small `Queue` trait that
the outbox implements. Then `web` depends on `blocking` and nothing goes back.

## STR-191 - A connection with a server and one without

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Conn` in `blocking/transport.rs` serves both, and says so in its field comments: `stop` is "what
stops a connection without a slot", `head` is "whether such a connection reads a head", and `phase`
and `whose` are copies of what the `Slot` has. `heeds_stop`, `stopping`, `late`, `read` and
`Closing::leave_place` each ask `slot()` first. The Tokio driver solves the same problem the other way: `Seat::alone` makes a
whole `Hall` for one connection without a server, so everything above is uniform.

That is one concept with two implementations, and the callback driver is left with a third state:
`blocking::serve_connection` has no way to be stopped at all. `ConnectionInfo` has no `stop`, whereas
`web::ContextInfo` does, and `TransportConfig::read_slice` documents "a stop of your own on a
connection that you drive yourself".

Make it a type that owns the place, the stop, the phase and the identity:

```rust
enum Tenure { Seated(Arc<Slot>), Own { stop: StopToken, stage: Cell<Stage>, phase: Cell<Phase>, whose: Whose } }
```

with `begin_head`, `claim`, `idle`, `resume`, `called_back`, `close` and `phase` on it. `Conn` is then
clocks, budgets and I/O. `Life` is already half of this. Or follow Tokio and give every standalone
connection a hall of its own. Either is better than both. `ConnectionInfo` gets its `stop` in passing.

`PhaseLock` can become an atomic. It guards one `Copy` enum that is only ever set and read whole.

## STR-192 - `lib.rs` of the server is its configuration module

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`lib.rs` holds `TransportConfig`, `ExchangeConfig`, `Admission`, `HeadTimeouts`, `TcpOptions`,
`UserTimeout`, `Peer`, `DrainReport`, the application of socket options, the arithmetic of the TCP user
timeout, four unit tests and `invalid_response`. Move the settings to `config.rs` beside
`setting.rs`, `Peer` to the identity of STR-185, `DrainReport` to `admission/hall.rs`, which makes it,
and `invalid_response` to `exchange.rs`.

## STR-193 - Settings of the server that do not apply

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Admission` is "shared by the blocking and Tokio listeners", but the Tokio loop reads neither
`listener_poll_retry` nor `worker_retry`. `web::blocking::Server` has `poll_retry` as a field of its
own beside it, and `worker_idle_timeout` is in `blocking::Config` for one server and on the server
struct for the other two. A setting that is accepted and ignored is worse than one that is missing.
Split `Admission` into what admission is (`max_connections`, `max_pending`, the times, `head_grace`,
`drain_timeout`) and `HostRetries`, which each server exposes as far as it has the thing that is retried.

`blocking::Config::cancel_on_disconnect` is valid for one of three entry points, and only without
keep-alive. Hence `Mode { ContextListener, SimpleListener, Standalone }`, `Config::validate_for`,
`simple()`, and two `InvalidSetting` variants. `Server::bind` accepts such a configuration, and
`Server::serve` refuses it after the port is bound. Make it an argument of the entry point that can use it:
`serve_with_context(Monitoring::..., handler)`, or a `ContextServer` that has the field and no
keep-alive. All of `Mode` goes.

## STR-194 - `Endpoint` should not know about TLS

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Endpoint::Tcp(Arc<TcpStream>, Security)` clones the whole `Acceptor` handle into every endpoint, and
every endpoint into the registry, the slot, the transport, the poller and `Taken`. It is used for one
decision, which side to shut when a reader is woken (`Security::wake`), and once for the handshake.
Everywhere else `Security::Plain` is a filler, in production code once and in about ten tests. The
accept loop should give `Accepted { endpoint, security }`, and the registry `Entry` should hold a
`WakeBy::{ Both, ReadSide, Steps }` computed when the slot is made. `Endpoint` is then a socket.

`endpoint.rs` as a file does four jobs: the sockets, how a listener accepts (`Source`), how a thread
is woken (`Bell`, `WakeError`, the Winsock pair), and what to shut (`interrupt`, `Security`). `Bell` is
used by the accept loop, the handler wait and the web poller. It belongs in a module of its own, or in
`straumr-time` next to `Timer`, whose waker it is.

## STR-195 - Types of the server owned by the wrong crate

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- **TCP user timeout.** `UserTimeout` and `effective_user_timeout` sit in this crate's `lib.rs`, while
  `Keepalive`, the sibling with the same rounding, capping and "MAX inherits", is in
  `straumr_time::tcp`, and `OptionName::UserTimeout` is there as well. Move it, with one function for
  the rounding.
- **Loading an identity.** `tls::Identity` wraps `straumr_tls::tls::Identity` and adds PEM reading, PEM
  writing and self-signing. `IdentityField` is `IdentityProblem` over again with `PrivateKey` added.
  Nothing in it is about servers, and a client with a certificate needs the same `from_pem`: the unit test
  `the_chain_of_a_client_is_kept_once` builds the *client's* identity with the server's type. Move
  them into `straumr-tls`, with `IdentityProblem` extended, and drop the wrapper.
- **`ServerPhase::waits`**, see CON-116, from `straumr-diagnostics` to here.
- **`admission::Position`, `ListenerNumbers`** are right where they are.

## STR-196 - Events of the server are written three times

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

Each `ListenerEvent` variant exists as the variant, as an arm of a hand-written `Debug` of about 150
lines, and as an arm of `diagnostic()` into `straumr_diagnostics::Event`. `Debug` is by hand only
because an `io::Error` must not be shown as it is. A field type `Quiet(io::Error)`, whose `Debug` is
`shown`, makes it a derive, and makes it impossible to add a variant that leaks. With `ConnectionRef`
from STR-185 the mapping to diagnostics is mostly field moves. The structured facts could then be one
type: a `ListenerEvent` that *contains* a diagnostics event and adds what only the local channel may
have, the peer's address and the error.

## STR-197 - The blocking driver and the web driver interpret `Exchange` twice

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Driver::drive_with` and `http1` in `web/drive.rs` are both a loop over `Exchange::poll` with the same
arms in the same order: read with `capacity`, note `idle_since`, take the place back, feed, `resumed`,
`after_read`, `decide`, `before_reply`, `finish`. Every rule about what is judged first is a
comment in both. `Closing` in `blocking/transport.rs` shows that a blocking stream can run an async
state machine whose calls are never pending. The same trick would let the callback server and the
stub be a `Wire` with a collecting handler over the web driver's loop, once that loop has moved below
`web` as `exchange::drive`. What is left of `blocking.rs` is `Decision`, `Context`, collection and
`Final`. This is the largest rewrite proposed here, and it removes BUG-072, CON-119 and most of CON-121 by
construction. If that is too much at once, a sans-IO `Exchange::next(..) -> Need` that also covers idle
and resume gives most of it.

## STR-198 - Hooks and locks between the blocking server and the poller

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Blocking` has `on_stop` and `on_evict`, each a lock around an `Option<Arc<dyn Fn>>`, set by
`web::blocking::Server::serve` after the `Hall` exists, because `Events` is made in `Server::new` and
the poller later. The `Hall` itself has the same late binding: `OnceLock` clock, `configure` that may
run once, `Stop::BeforeStart`, defaults for `drain` and `grace` until then, and `expect("configured
before admission")`. All of it exists so that a handle can be given out before serving. A handle that
holds a `StopSource` and a `OnceLock<Arc<Hall>>` lets the hall be built complete, with its driver, hooks,
clock and budgets, at the moment of serving. `Stop::BeforeStart` then is "the source was marked before
there was a hall", and the drop guard of BUG-069 has a natural home.

## STR-199 - Names of the server that collide

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

These cost a reader more than they look, and the code already works around them:

- `Driver`: the trait in `admission/hall.rs` and the struct in `blocking.rs`. `listener.rs` imports the
  trait as `Reaches`.
- `Place`: in `admission.rs`, `goodbye.rs`, `stop.rs` and `web/concurrency.rs`, with four meanings.
- `Security`: `straumr_diagnostics::ServerSecurity as Security` and `blocking::endpoint::Security`.
- `Connections`: the public counters in `events.rs` and the registry view in `listener.rs`.
- `Counts`: in `events.rs` and `stub.rs`. `Upload`: in `web/drive.rs` and `web/blocking.rs`.
- `Socket`: public in `endpoint.rs`, private in `transport.rs`, and a trait in `straumr-time`.
- `Reason`: `hall::Reason`, and `AdmissionRejection as Reason` in `door.rs`.

## STR-200 - Tests of the server's core

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `tests/conformance.rs` is the most valuable test of the crate: one table over eight drivers. It is
  also what holds together the duplicated decisions of chapter 3. Each of those that gets one owner
  makes a group of rows a check of that owner.
- The directories mirror how binaries were merged rather than the design. `tests/suite/failures.rs`
  pulls its parts from `tests/failures/` and `suite/threads.rs` from `tests/threads/` by `#[path]`,
  while `suite/stub.rs` nests in `suite/stub/`. `tests/tls.rs` is a binary with three `#[path]`
  modules. Move the parts below their parents and every `#[path]` but those to `support/` can go.
- `tests/suite/threads.rs` has little to do with `threads.rs`, whose tests are in `src/threads/tests.rs`.
  It is the suite of `web::blocking::Server`: handlers, listeners, drain, producers, compression.
- `suite/making_room.rs` and `tests/tls.rs` do run the callback server beside the two web servers, but
  the files are gated on `web`, `tls` and `tokio` together. In a build without `web`, which STR-190 calls a
  different program, neither eviction nor TLS of the callback server has an integration test.
- `src/blocking/tests.rs`, `tests/suite/blocking.rs`, `suite/failures.rs`, `tests/conformance.rs` and
  `tests/tls.rs` each define scripted `blocking::Stream`s with the same four methods. One scripted
  stream in a support module would do, and would follow a change of the trait (STR-186) once.

## STR-201 - Two timelines in one `Instant`

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

The server's clock is the application's and may stand still. The system's is not. Both are
`Instant`, and which one a value belongs to is said in comments (`// real-time:`).

- `park::SystemInstant` is a type for it, but private to the poller and with a public field.
- `straumr_time::SystemWake` is another one, in the crate where it belongs. `Poller::watch`
  converts between the two.
- Everywhere else it is a bare `Instant`: `admission::door::Wait` has `until: Deadline` (server)
  beside `retry` and `now` (system), and `next_accept(&door, wait.now)` would accept `hall.now()`.
  So do `HostTime::host_time`, `drive::Socket::glance_at`, `Crowd::since`, `Poller::retry_at` and
  `admission::retry_at`.

One `SystemInstant` in `straumr-time`, with arithmetic, returned by the one function that may call
`Instant::now()`, and no conversion to `Deadline`. The `// real-time:` comments then become
unnecessary, because the type says it.

## STR-202 - Bools of the web runtime that decide something

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

| Where | What it is | Better |
|---|---|---|
| `Wire::head(bool) -> bool`, `Slot::transition(bool)`, `Conn::reads_head(bool)` | "claim the request" or "begin a head", and whether the place is still ours | `Seat` below already has `claim()` and `begin_head()`. Keep those two all the way up, and return a `#[must_use]` `Claim { Kept, Lost }`. A dropped `false` here serves a request after a stop. |
| `Wire::idle -> bool` | the same | the same `Claim` |
| `h2::Over::close: Option<bool>` | whether to say goodbye, and whether input is unread | carry `Option<Goodbye>`, which exists |
| `h2::Stream::send -> Result<bool, Option<SendError>>` | "ends the stream"; an error without a cause "has been told" | `enum Sent { More, Ended, Broken(Option<SendError>) }` |
| `h2::Start::timed_sources`, `Job::timed_sources`, `Page::timed_sources` | whether `Patience` applies. `drive` computes it as `w.patience().is_some()` and drops the value; `Page` then builds the same `Patience` again from `Config` | pass the `Option<(Patience, Arc<dyn Clock>)>` itself through the three |
| `Blocks::new(.., follows: bool)`, `Settle::done(replied: bool)`, `Ask::{told, room, moved}` | positional or independent flags | small enums |
| `mail::Look::parks: Option<bool>` | the body is left alone, or no longer, or no news | `Option<Parking>` |

## STR-203 - Numbers of the web runtime that can be swapped, or mean two things

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `Concurrency::with_queue(parallel: usize, waiting: usize, timeout)` is public API with two
  adjacent `usize`. `with_queue(64, 4, ..)` compiles and is a different limit. Use a builder
  (`Concurrency::new(4).queue(64, timeout)`), which also removes the "no queue if either is zero"
  normalisation from the constructor.
- `Http2::reset_budget(burst, per_response)` and `control_budget(burst, per_work)` have the same
  problem and take it from the engine's `Config`.
- **`Config::upload_yield_every` has two units.** Its own documentation says parser events on the
  asynchronous path, and reads that find something on `blocking::Server`. HTTP/2 does not use it at
  all, which is not said. One setting, three meanings. Either count one thing (blocks delivered)
  everywhere, or drop the setting, since `h2` lives well with a constant (`ROUNDS`).
- **`BLOCK` is five decisions in one constant.** It is the unit of progress for deadlines (`Pace`),
  the size of a read, the most that `Ahead` keeps, the least that an `Outbox` holds, and the size
  of the pipe of a worker and of `runtime::sse`. `src/tuning.rs` states the opposite principle: "two
  values that are equal here have nothing to do with each other unless one is made from the other".
  Name each and derive them explicitly.

## STR-204 - Failures of the web runtime that are only prose, or lose their reason

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- **`HandoffRefused` is a unit struct for five different mistakes**: a 101 or a 2xx to `CONNECT`
  without anything to take the connection over; a takeover on a reply that does not switch; a
  takeover meant for another driver, such as `Reply::session` on Tokio; part of the request was
  not read; and HTTP/2, which has none. The client gets a 500, and the operator reads "nobody can
  take the connection over from this driver", which is wrong for three of them. `drive::answer` and
  `h2::job::answer` know which it was at the point where they build it. Give it a reason.
- **`local::bind`** reports a parent that is writable by others or has the wrong owner
  (`PermissionDenied`), a file in the way (`AlreadyExists`) and a live server (`AddrInUse`) as
  strings in an `io::Error`. The system's own `EACCES` has the same kind as the first. A deployment
  that wants to act on "somebody else is serving" as against "fix the directory" has to match text.
  Add a public `UnixBindError` as the payload.
- **Internal faults are typed only in part.** `DriverFault` exists for this, but
  `h2::Conn::digest` ("server received a response event"), `Exchange::poll` ("unexpected HTTP head
  state"), `runtime::Local::bind` ("Unix listener owner ended during bind") and
  `producer::broken_off` make strings.
- **`Cancelled::MailboxClosed` is a public variant for a private sentinel.** `h2::job::gone` says
  that it is "never told to anybody", and `Job::work` swallows it by asking `mail.is_over()`. It is
  there because `Runs::alive` must return a `Cancelled`. With a type of its own for "nobody wants
  this any more" in `Runs`, the public enum loses a variant that no caller can meet.

## STR-205 - One connection, seven traits

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`drive::Runs`, `drive::Wire`, `h2::Stay`, `h2::Link`, `goodbye::Closes`, `runtime::Owner` and
`drive::Glance` describe one thing between them. The same question appears in several of them:

| Question | Asked through |
|---|---|
| is it over | `Runs::alive`, `Stay::alive`, `Closes::over` |
| is there a stop | `Wire::stopping`, `Stay::poll_stop`, `Closes::is_stopping` |
| what is it at | `Wire::phase`, `Stay::phase`, `Closes::enter` |
| does it keep its place | `Wire::{head, idle, resume}`, `Link::{poll_evicted, evicted}`, `Closes::leave_place` |
| read and write | `Wire::{read, idle_read, read_arrived, write}`, `Link::poll_{read,write,flush}`, `Closes::{finish, skip}` |

Consequences that can be seen in the code:

- `Link::wire()` hands out the `Wire` inside the link, so `h2::Conn` uses both faces of one object
  (`link.phase`, `link.wire().phase`).
- Each driver has a `Socket` or `Direct`, a `Line` and an `Ashore`, three types for three stages.
- The tests of `h2` have three wrappers (`Stuck`, `Quiet`, `Buffered`), each forwarding some eleven
  methods to change one or two.
- **The defaults are permissive.** `Wire::{head, idle}` default to "yes, serve it", `stopping` to
  no, `Runs::alive` to `Ok`. A driver that forgets one compiles and serves after a stop. Defaults
  here should not exist.

**Proposal, and it is a rewrite.** Split along the real seam:

- `Io`: `poll_read`, `poll_write`, `poll_flush`, `poll_finish`. A blocking stream is one whose polls
  never return `Pending`, as `transport::Closing` does it already.
- `Station`: a concrete struct, not a trait, over `Seat<D>`, `Life`, the stop and the phase, with
  `claim`, `begin_head`, `idle`, `resume`, `leave`, `alive` and `poll_stop`. A connection without a
  server has a station without a hall. `Held`, the head and stop fields of `transport::Conn`, and
  most of `Slot` go into it.
- `Wait`: how a driver waits when nothing moves (a Tokio alarm, or an `Ask` to the executor).

HTTP/1.1 and HTTP/2 then both take `(Io, Station, Wait)`. Deadlines around reads and writes, now in
`runtime::timed`, `Conn::attempt` and `h2`, are written once above `Io`. Releasing the socket while
work goes on is dropping the `Io` and keeping the `Station`, so `Stay` and both `Ashore` disappear.
BUG-077, CON-126 and CON-116 come out of this almost for free.

What makes it hard: in-place synchronous producers write through the connection with `block_on`
(`drive::Sink`), and the upload on the blocking server is lent to other threads. Both can be done
over an `Io` whose waits block, but they are the parts to design first.

## STR-206 - Files of the web runtime that do several jobs

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**`h2.rs`** (2,059 lines): the public settings (`Http2`), what is kept of a cancelled upload
(`Retention`, which stands above the imports, between two `mod` lines), the traits, the shared read
block (`Input`, `READ_INTO`), one stream, the order of sending (`Queue`, `fill`, `join`), and the
connection. Split into `h2/{settings, link, input, stream, schedule, conn}.rs`. The schedule and
`Input` can be tested alone.

`h2::Conn` has 30-odd fields. About a dozen of them (`eof`, `draining`, `stopped`, `evicted`,
`served`, `resumed`, `dismissed`, `told`, `last`, `farewell`, `idle`, `buffered_reply`) are a state
machine written as independent flags. Comments and `debug_assert!`s say which combinations cannot
occur. At least the end is one enum:
`Open`, `Leaving { why, until }`, `Said { result, told }`. `excused`, `parting`, `heads`, `dismiss`
and `settle` would then match instead of combining six bools each.

`Stream` has the same in small: `open`, `complete`, `cut`, `expects`, `continue_due`.

**`blocking.rs`** (1,920 lines): the public server, the executor (`Exec`, `Call`, `Crowd`), the
session API (`Session`, `Event`, `Next`, `Notify`, `parked`), the HTTP/1.1 wire, the HTTP/2 line,
the lent upload, and the public `Stream`. Split into `server`, `exec`, `session`, `wire`, `upload`
and `stream`. Much of its import list then becomes local.

**`drive.rs`** (1,827 lines): public settings (`Config`, `OnDisconnect`, `Resources`), the driver of
a caller's blocking stream (`serve_connection` and the `impl`s for `&mut Socket<S>`), the traits,
the upload, the producer's sink, the buffers, and the HTTP/1.1 loop. The settings belong in
`web/config.rs`, the blocking stream beside the other drivers, and what is left is `web/h1/`, the
counterpart of `h2/`. `drive/memory.rs` is a third driver and public API (`App::exchange`), not a
part of the second.

**`runtime.rs`** (1,667 lines): `App::request_timeout`, the wire, the line, the server, the task
set, `sse()` and the Unix listener `Local`. The task that `Server::run` spawns is a hundred lines of
closure with five places to return from. Make it a type, `Session`, with setup, handshake, serving
and upgrade as its steps. The blocking `Worker::run` has the same steps and could be read beside it.

**`sync.rs`** (1,054 lines): permits and workers, leave to block, offloading, routes and their
documentation, and the pipe. The routes belong with `routes.rs`, the pipe in a file of its own.

**`concurrency.rs`** is a fair semaphore with a queue. Only the three conversions into `Reply` and
`io::Error` know of the web. The rest could be in a crate below. Its clock is a finding by itself:
`ManualQueueClock` is a second, public, hand-driven clock beside `straumr_time::Clock`, with a timer
queue of its own. It exists because the queue reads its clock with the line locked, and a foreign
clock must not run there. `Outbox` has solved the same problem ("each step is judged by a time that
was asked for before the lock was taken"). Do that here, take an `Arc<dyn Clock>`, and remove the
type.

**`local.rs`** is about sockets in the file system, with no web in it. It belongs beside the
listeners.

## STR-207 - Three words for what a parked connection waits for

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`blocking::asks::Ask` (what the connection says), `park::Interest` (what the poller takes) and
`park::Signals` (six bools that `Interest` expands into) describe one wait. `Exec::advance`
translates the first into the second, and there the meanings shift: `Ask::Input { room: true }`
becomes `Interest::Duplex`, which also hears calls, while `room: false` becomes `Interest::Input`,
which does not. `Duplex { input: false, room: false }` and `Called` differ only in whether a
notification counts, which neither name says.

One struct, `Wait { input, room, heeds: Calls | News | Both, times }`, made by the connection and
taken by the poller, removes two of the three and the translation. The outbox's `Room` and `Later`
are the one real special case (`pump`, `deferred`).

The loop that is repeated after each registration ("whoever came before the registration found
nobody to wake": twice in `Exec::advance`, once in `Pump::arm`) belongs in `Poller::park`, which
could take the check as an argument. Forgetting it is a lost wake-up, and that is hard to test.

## STR-208 - Tests of the web runtime

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- **The set of drivers is defined over and over.** `enum Driver` or `enum Kind` with its own
  start-up code is in `tests/conformance.rs`, `tests/tls.rs`, `tests/established.rs`,
  `tests/failures/deadlines.rs`, and `tests/suite/{disconnect, streams, http2, refusals,
  making_room}.rs`. Others loop over `for tokio in [false, true]`. They do not cover the same
  drivers, and HTTP/2 is a separate suite, so BUG-074 fell between two of them. Put one matrix into
  `tests/support`: server (Tokio, threads, a stream of one's own on either, memory) by protocol
  (HTTP/1.1, HTTP/2) by transport. A test then says what it *cannot* run on, as `Needs` in
  `conformance.rs` does.
- **The layout follows how the binaries came about.** `tests/suite/http2.rs` includes
  `../http2/*.rs` by `#[path]`, `threads.rs` includes `../threads/sessions.rs`, `web.rs`
  `../web/*.rs`, and so on, so each subject lives in two directories.
- **Names mislead.** `tests/suite/cancellation.rs` and `tests/suite/blocking.rs` are about the
  callback server, while the blocking web server is in `threads.rs`. `tests/runtime/moved_bodies.rs`
  tests the blocking server for the most part. `tests/http2/cancellation.rs` has a test of HTTP/1.1
  (`whoever_reads_a_body_over_http1_hears_that_the_time_is_up`).
  `web/h2/job/flow_control.rs` is a test module without saying so.
- **Unit tests of `h2` reach into the fields** of `Conn` (`conn.input = ..`, `conn.turns[3] = 3`,
  `conn.buffered_reply = ..`). They pin the flags that STR-206 wants to replace. `Script` and
  `Conn::turn` are the better entry, and newer tests use them. Move the others over first, and the
  state machine can be changed afterwards.

## STR-209 - Every HTTP/2 request clones the whole `Config`

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**Every HTTP/2 request clones the whole `Config`** (`h2::Conn::start`, `self.cfg.clone()`), and
`Connection::prepare` clones `ContextInfo` and `Threads` as well. The Tokio server already has an
`Arc<Config>` and gives up the sharing in `drive`, which does `cfg: cfg.clone()` for
`h2::Start`. One `Arc` of what all requests of a connection share (app, config, info, threads)
would remove this and four of the fields of `h2::Conn`.

## STR-210 - Several full scans of all streams in one turn of HTTP/2

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**Several full scans of all streams in one turn of HTTP/2**: `fill`, the loop in `settle`, the
`open` checks in `settle`, `dismiss` and `parting`, and `phase`. `reset_by_peer` also locks the
mail of every closed stream to sum what is kept. A count of open streams and a running total of
kept bytes, held by the collection of streams, would do. Not measured.

## STR-211 - Doubled names in the web runtime

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- **`Held::wake` in `runtime`** is a clone of `seat.handle`, which is public on the same struct.
- **`Exec::run`, `resume`, `go` and `advance`** are four names for one function with a bool.

## STR-212 - The body limits that are not `BodyLimit`

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`BodyLimit` is used well for routes and readers. Beside it:

- `CollectionLimits::bytes: u64` (`routes.rs`) is wrapped in `BodyLimit(..)` at every use: four times in
  `extract.rs` and once in `Body::receive`.
- `multipart::Limits { parts: usize, header: usize, part: u64, total: u64 }` has two pairs of siblings that
  can be swapped without a complaint. `part` and `total` differ by 4% by default, so a swap would pass most
  tests.

Proposal: `BodyLimit` for `bytes`, `part` and `total`, and small types for the count and the head size.

## STR-213 - Media types

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

A media type is a `&str` or bytes everywhere, and each user has its own idea of validity:

| Site | What it accepts |
|---|---|
| `media::declared` | one field, two tokens, well-formed parameters |
| `Reply::compress_for` | first field, UTF-8, `str::trim` (Unicode whitespace), lower case, no token check |
| `Compression::worth_compressing` | whatever comes out of that, `"nonsense"` and `""` included |
| `Embedded::new` | any non-blank field value |
| `Directory::serve` | anything, unchecked (BUG-085) |
| `Part::raw_content_type` | the raw text, honestly named |
| `Reply::json`, `sse::MEDIA_TYPE` | literals |

`field::essence` says in its comment that callers choose their own whitespace and validation policy. That
is the problem, stated. Outside the scope, `crates/straumr-http/src/resume.rs` and
`crates/straumr-proxy/src/pac/script/document.rs` split on `;` by hand for the same purpose.

Proposal: `MediaType` in http-core with `kind()`, `subtype()`, `suffix()`, `parameters()` and constants for
the well-known ones. `Embedded` and `Directory` take one, `worth_compressing` takes `&MediaType`, and the
parser in `media.rs` moves there.

## STR-214 - Entity tags and their strength

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Asset::etag` is a `&'static str`. `Embedded` parses it and then stores the string **and** the parsed tag
side by side, and `files::Meta` carries both on (`tag`, `parsed`). `Publication::tag` formats a string,
which `Directory::find` parses again, with a failure path that cannot happen. `EntityTag` borrows and
cannot be written out, which is why.

Also, the check for a strong tag in `Embedded::new` is
`parse(..).filter(|_| !asset.etag.starts_with("W/"))`, although `EntityTag::strong` exists for exactly
this and the client uses it.

Proposal: an owned `ETag` that can be formatted, and a separate `StrongETag`. `Asset` takes the strong one,
and `AssetError::InvalidStrongTag` goes.

## STR-215 - The wall clock as a loose argument

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Directory::serve(&head, raw, mime, now: Option<SystemTime>)` and `conditional::plan(.., now)` ask the
caller for `req.info().clocks.time()`. The compiler accepts `Some(SystemTime::now())`, which bypasses the
injected clock, and `None`, which silently disables a date form and the bound on `Last-Modified`.
`Embedded::serve` takes only the head, so the two kinds of files have different signatures for one job.

Proposal: `serve(&self, req: &Request, ..)` for both, and `conditional::plan` on a type that a request
gives. As an escape hatch, use a named `WallTime` that only `Clocks` mints.

## STR-216 - Zero as "none of them"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

Three error fields count from one and use zero for something else:

- `part` in `ContentError::Multipart` and `BodyError::MultipartLimit`: zero is "before the first delimiter".
- `FileError::component`: zero is the root.
- `JsonPosition::column`: zero is "ahead of the first".

A caller that branches has to have read the comment. Use `enum FormPlace { Preamble, Part(NonZeroUsize) }`
and the like.

## STR-217 - Bools that name a kind

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `ContentError::Json { malformed: bool, .. }` and `Path { malformed: bool }`: an enum
  `Fault { Malformed, Unexpected }`. `is_malformed` then has one source.
- `App::cors: bool` and `App::has_deadline: bool`: see STR-222 and BUG-083.
- `Rule { singleton: bool, quoted: bool }` in `forwarded.rs` is private and clear enough.

## STR-218 - Failures of the web layer that say too little to branch on

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `Directory::open` and `open_at` return a bare `ErrorKind::InvalidInput` for a relative root, a relative
  base, an absolute child and a Windows prefix. Four mistakes, one value, and no text at all. "The document
  root is not a directory" exists only as prose. A `RootError` fits beside `AssetError`.
- `InvalidReply::SettledErrorTooLarge` is not an invalid reply but a limit that a filter exceeded. It sits
  in that enum because there was no better place. A caller matching on `InvalidReply` to find programming
  mistakes gets a size limit as well.
- What became of a request is spread over `Reply::timed_out()`, `refusal()`, `error()` and
  `upload_failure()`, with no statement of which can occur together. A logging layer has to ask four
  questions in the right order. The private `Trouble` holds six fields for it. One
  `Reply::outcome() -> Outcome<'_>` (`Answered`, `Failed(..)`, `Refused(..)`, `TimedOut`), with the upload
  failure beside it, would do. It would also separate `error` from `spoiled`, which `error()` merges
  although `drive::tell` reports them in different phases.

## STR-219 - `forwarded` does not know `Peer`

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Policy::resolve(&head, peer: IpAddr)` needs an IP address. `ContextInfo::peer` is a `Peer`, which can be
`Unix`. A reverse proxy on a Unix socket is the most natural trusted proxy there is, and for it the
application must invent an address, presumably loopback, and then trust that address in its predicate. Take
`Peer`, and let the trust decision be made on it. `Policy::new` could then also be tied to a `ListenerId`
(STR-185), since the documentation demands one policy per listener.

## STR-220 - `Response` and `Reply`: separate the head from the body

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

This is the change with the largest payoff.

`straumr_http_core::Response` holds status, fields and *either* bytes *or* a promise of framing without a
body (`content_length(n)`, `chunked()`). That suits the sans-IO engine. The web layer builds
`Reply { response, body: ReplyBody, beside }` on it, and the two halves have to agree. They are kept in step
by constructors, by `debug_assert!`s ("it is buffered"), by the swap with `invalid_response()` whenever a
builder method needs the value, and at the end by the driver. What this costs today:

- `InvalidReply::{MissingProducer, InvalidHandoff, SwitchingStream}`: all are run-time 500s for something the
  signature could rule out.
- `DriverFault::{MissingSource, MissingBody, HandoffMismatch}`, for the case that they disagree anyway.
- BUG-079: the promise without a body is legitimate in answer to `HEAD`, and is refused.
- BUG-080: `Reply::stream(Response::text(..), ..)` compiles, and drops the text.
- `Beside::undeclared` and `Reply::answers`, which exist only because "nothing was said of a body" gets lost
  once a filter is added.
- The length is worked out by `Streamed::declared`, `Streamed::length`, `Reply::length` and `Owed::of`, each
  matching on `OutgoingBody` with its own idea of the remaining variants.

Shape to aim for:

```rust
struct ResponseHead { status, fields, close }       // no body, no framing

enum ReplyBody {
    Unsaid,                                         // Response::new: HEAD learns nothing
    Whole(Bytes),
    Promised(u64),                                  // only for HEAD, no source
    Stream { source: Source, declared: Option<BodyLength>, chain: Option<Chain> },
    Handoff(Upgrade),                               // made from a SwitchHead or a CONNECT success
}
```

- `Response` remains as "head and whole body", the thing handlers return, without `chunked` and
  `content_length`.
- `Reply::stream` takes a `ResponseHead`, which has no body to lose.
- `Reply::takeover` takes what `Response::switching_protocols` returns, a type of its own, so
  `InvalidHandoff` and `SwitchingStream` cannot be written.
- Framing is *derived* from `ReplyBody` in one function, for HTTP/1 and HTTP/2.

This crosses into `crates/straumr-http-core/src/out/response.rs` and the drivers. It is a real rewrite and
I would do it. Much of the defensive code in `reply.rs`, `stage.rs` and both `answer` functions exists for
this one missing distinction.

## STR-221 - The folder does not show the layers, and the dependencies run upwards

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`web/` is a flat list of about forty files in which `cors.rs` sits beside `epoll`. In it, the message types
depend on the machinery that runs them:

- `reply.rs` imports `Upgraded` and `BLOCK` from `drive`, `blocking::{Stream, Session, Notify}`,
  `runtime::Stream`, `sync::{Offload, Workers, Ambient, pipe, terminal}` and `blocks::Owed`.
- `filter.rs` takes `BLOCK` from `drive` (it is `crate::tuning::BLOCK`) and `terminal` from `sync`.
- `request.rs` contains `Connection`, `Mode`, `Pending` and `Reporting`, which only drivers use, and
  `is_coded`, which is about header fields.
- `conditional.rs`, `coding.rs`, `cors.rs`, `forwarded.rs`, `headers.rs`, `media.rs` and `field.rs` need
  nothing but http-core. They are pure functions of a request head.

A grouping that follows the seams:

```
web/
  app/        App, Routes, Route, Next, rewriting, dispatch, registration of every kind of handler
  message/    Request, Reply, Body, Values, Params, trailers, builder
  content/    coding, compress/, media, decode, multipart, conditional, files/, sse
  policy/     cors, forwarded, headers (credentials and cookies)
  body/       filter, blocks, chunks, producer, stage         (what a body is on its way out)
  serve/      drive, h2, park, runtime, blocking, sync, concurrency, outbox, local
```

with the rule that `message`, `content` and `policy` may not name `serve`. What stands against it now is
short: `Upgrade` (STR-224), `Home`/`Offload`, `BLOCK`, `terminal`, and the driver half of `request.rs`.

`content/` without `files` and `compress` is sans-IO and just as useful to `src/blocking.rs` and the stub
server, which have no negotiation, no conditional requests and no media type check today because these are
behind the `web` feature. The grammar parts (`MediaType`, ranges, codings, preferences) belong in http-core,
which already owns `EntityTag`, `HttpDate` and `ContentCoding`. The current cut puts the types in the core
and the rules about them in one of their consumers.

## STR-222 - `App` is assembled from five files, and its settings are special cases

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`App` has inherent methods in `app.rs`, `sync.rs`, `compress.rs`, `runtime.rs` and `drive.rs`. Its fields
are `routes`, `rewrites`, `cors: bool`, `has_deadline: bool`, `compression` and `workers`, and `App::serve`
is a hand-ordered sequence: rewrite, expectation, preflight, dispatch, settle, compress, report the
refusal, decorate. The order is right and well documented, but it lives in one function body with `#[cfg]`s
between the steps, and part of it (`decorate`) must be repeated by whoever makes a reply without the app:
`drive.rs` twice and `h2.rs` once.

- Make the outer steps a list of `Envelope`s with two hooks, `before(&head) -> Option<Reply>` and
  `after(Reply, &Remembered) -> Reply`, plus a mark saying whether the step also applies to answers the
  server makes itself. CORS and compression become two of them, the drivers call
  `app.finish_own_answer(response)`, and a second CORS policy does not need a second bool.
- `permissive_cors()` as a `bool` has room for one policy. If CORS stays, it wants a
  `Cors { origins, methods, credentials, .. }` that decides preflight and actual response together. They
  are now two functions that agree on `*` by each having the literal.

**Registration.** There are four kinds of handler (`route`, `blocking_route`, `sync_route`,
`collected_route`), each with a `try_` form, and all eight exist on `App` and on `Routes`: sixteen methods,
the first eight forwarding. With `typed` and `typed_blocking` the kinds multiply once more, which is why
`collected_route` needs the manual `req.body = body.into()` that the extractor documentation shows. Make
the kind a value instead:

```rust
routes.add(Method::POST, "/sum", LIMIT, collected(&few, typed(&state, sum)))?;
```

with `impl IntoHandler` for async closures and constructors `blocking(f)`, `limited(&few, f)` and
`collected(&few, f)`. One `add`, one panicking form, and `App` exposes `routes()` instead of forwarding.
`collected` then can put the received body back for a typed handler itself.

## STR-223 - A request's head and body disagree by design

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Request { pub head, pub body }` lets a layer replace either. The comments keep warning about it ("the
`content-length` that a handler finds in the head may be that of another one"). Whether content is coded is
read from the head, whether it is empty from the body, its length from the body, its type from the head. A
layer that decodes has to edit `content-encoding`, `transfer-encoding` and `content-length` by hand and then
assign the body, which takes twenty lines of example in `Route::any_content_coding`.

Move the facts about the content to the content: `Body` carries its length (as now), its codings and its
media type, taken from the head once by the driver. `Request::replace_content(body, codings)` changes body
and head together. `Route::any_content_coding`, `media::uncoded` and `media::declared` then ask the body,
and CON-105 has one answer inside a request. A builder for layers that *do* want a mismatch can keep the raw
fields.

## STR-224 - `Upgrade` lists every driver

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`reply::Upgrade` has the variants `State`, `Tokio`, `Takeover` and `Session`, one per way that some driver
can take a connection, and each `Wire::takes` accepts one or two and gives back the rest, which ends in
`HandoffRefused` and a 500 on the first request. An application written for one server and moved to another
finds that out in production.

It cannot be known at registration what a handler will return. But a route can *say* that it upgrades:
`Route::upgrades(kind)`, or a handler constructor `takeover(f)` in the scheme of STR-222. Servers can then refuse
at setup, as they already do for `request_timeout`. The `State` variant is a protocol between
`Reply::upgrade` and `serve_connection` over `Box<dyn Any>`. A type parameter on a `Handoff<T>` key would
give the caller its type back.

## STR-225 - Files of the web layer doing several jobs

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- **`reply.rs`** (1397 lines): the reply type, the classification of errors into statuses, the policy for
  failed uploads (`settled`, `answer_upload`, `settle`), trailers and their driver-side reader (`Closing`),
  the way a writer that declared nothing is checked (`run_empty`), the sources of a body and where they run
  (`Source`, `Home`), and upgrades. The upload policy alone is worth a file: it is the subtlest rule in the
  layer (`replaced`, `deliberate`, `kept`), and its state is spread over `Trouble` and two callers.
- **`request.rs`**: public type, driver assembly, content-coding check.
- **`routes.rs`**: owns `CollectionLimits`, which is about bodies.
- **`app.rs`**: owns `vary` and the `Task` alias that many other files of the layer use.
- **`files.rs`** and `files/disk.rs`: the generic part (`Meta`, `Delivery`, `method_refusal`) is mixed with
  `Embedded`, and `disk.rs` begins with `use super::*`.
- **`src/failure.rs`**: `BodyFormat`, `Format`, `ContentError`, `MultipartLimit`, `MultipartProblem`,
  `JsonPosition`, `FieldError` and `DeclarationError` are types of the web layer that live at the crate root
  because `BodyError` holds them. The callback server can produce none of the content variants. A
  `BodyError` that is only about receiving (`Timeout`, `TooLarge`, `Peer`, `Io`, ..), wrapped by a web-level
  `ContentFailure`, would let `src/blocking.rs` return an error whose every variant can happen there.

## STR-226 - Blocking mode is state on the body, restored by two guards

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Body::mode` is set for good by `blocking()`, for one call by `receive` (with a `Restore` guard), and for one
call by `Multipart::wait` (with a `Blocks` guard). There is a test that cancelling restores it. The mode is a
property of *a read*, and `Feed::poll_feed` already takes it as an argument. Pass it down from
`Body::read(buf, mode)`, let `BlockingBody` and the two `_blocking` paths say `Blocking` and `AsyncRead` say
`Async`, and the field, both guards and the test go.

## STR-227 - Test layout of the web layer

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`tests/suite/main.rs` says that tests which own process state run separately. By that rule
`tests/routes.rs`, `tests/router.rs`, `tests/content_coding.rs` and `tests/in_process.rs` would belong in
the suite: none of them starts a server or touches process-wide state that I could find.

- `tests/suite/web.rs` pulls in `tests/web/*.rs` by `#[path]`, and those start with `use super::*`, so the
  imports and three helpers of one file are the environment of eight others.
- `tests/content_coding.rs` is about codings of *requests* and `tests/web/coding.rs` about codings of
  *replies*. Neither name says so.
- `tests/web/admission.rs` also holds handoffs, panics, shutdown and worker limits. `tests/web/requests.rs`
  holds sessions, events, the router, JSON and status conversions.
- Building a `RequestHead` by feeding a `ServerConn` is written out in `compress.rs` (six times),
  `conditional.rs`, `headers.rs`, `media.rs` and `tests/suite/web.rs`. `Request::build` or
  `OwnedRequestHead::build` does it in one line. This is mere repetition and harmless, but it shows that the
  test code has not taken up the newer API.

If STR-221 is done, give tests the same folders as the source.

## STR-228 - `Directory` reads the whole file for each request

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Publication::Local` hashes the selected file for every GET, HEAD, range and 304. This is documented. For a
large file and small ranges it is quadratic work for the client's convenience, and it is an easy way to make
the server read. Conditional and range requests are where a validator should *save* work. A small cache keyed
by device, inode, size, `mtime` and `ctime` in full resolution would keep the guarantee that the test
`equal_timestamps_and_sizes_do_not_identify_a_publication` is after, since `ctime` cannot be set back. The
platforms without one can go on hashing.

## STR-229 - Mistakes in a `Path<T>` show up at the first request

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`PathError::Route` means that the route and the type do not fit. `extract/path.rs` separates that carefully
from a bad value, and much of it (number of captures, their names, a scalar for two captures) depends on the
pattern alone. If `typed` handlers were registered as values (STR-222), registration could run each argument's
`check(&Pattern)` and fail at startup, where a duplicate route already does. `Request::param("id")` has the
same problem without any types: a typing mistake in the name is a `None` that examples `unwrap`.

## STR-230 - A predicate that cannot capture, and defaults from a whole configuration

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `Compression::worth_compressing` is a plain `fn` pointer, so a list read from a configuration cannot be
  used. An `Arc<dyn Fn>` costs nothing here.
- `RequestBuilder` takes its default limits from a whole `web::Config::default()`.
  `ExchangeConfig::streaming().limits` is the thing meant.

## STR-231 - `CloseCode` can hold codes that may never be sent

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`CloseCode::new(u16)` is total, and `is_sendable()` is asked again in `CloseFrame::new`, in `close_status` (`conn/recv.rs`) and
in `EngineFailure::reply`. `CloseCode::ABNORMAL` is used as an in-band "no Close" marker there. Split it: a
`CloseCode` that can be on the wire (constructor returns `Option`; `CloseFrame`, `Connection::close` and the parser take only
this) and a `CloseStatus { Received(CloseCode), NoStatus, Abnormal }` for reporting. `EngineFailure` then says "send this" or "send nothing"
directly. `Connection::close(code, &str)` should take a `CloseFrame`. The role rule for 1010
(`CloseFrame::initiate`) stays in the writer.

## STR-232 - Instants and spans share a type in the WebSocket

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- `Millis` is "a point on the caller's monotonic clock", but `Millis::ceiling` also converts delays, and
  `Timeout::After` stores one.
- The drivers pass a *second* spelling of an instant: `Duration` since an `Epoch`. In `tick(elapsed)`,
  `record_input(elapsed)`, `start_ending(now)`, `output_stalled(begun)`, `write_end(now)`, `check_progress(elapsed)`
  a timeout can be passed for the time without an error.
- `Millis` has a public field, so any `u64` becomes a time anywhere.

Because the two spellings have different resolution, each call site picks a rounding, and they do not agree. See BUG-094.

Proposal: one opaque instant with nanosecond resolution (`Instant` itself, or a `Tick`-like newtype in
`straumr-time` for callers without one), and `Duration` only ever for spans. `Epoch`, `Point`, `Timeout`'s byte array
and `Millis::{from_duration, ceiling}` go.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

In `driver/`, `now: Duration` is a *point* (elapsed since an epoch). It passes through the same signatures as real lengths: `cap(time: Duration)`, `paced(at: Duration, now: Duration, ..)`, `output_stalled(begun: Duration)`. Beside it are `Millis`, `Instant` (`Core::wanted`, `Timer::at`), `Deadline` and `Cutoff`, with hand conversions (`Duration::from_millis(ms.as_u64())` in both pumps). The rounding rule (starts round up, observations round down) is chosen again at each call: `Millis::ceiling(now) + LAST_ANSWER_TIME` in `unanswered`, `Millis::from_duration(now)` in `answer_due`.

Introduce `Reading` for elapsed time on the connection's clock, made only by `Epoch`, with `.as_start()` and `.as_observation()`. Let `Epoch` be the only thing that turns a `Millis` into a `Deadline`.

## STR-233 - Host and target travel as two strings although `Destination` exists

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`Destination` (`url.rs`) is exactly the validated pair. But `ClientHandshake::write_request(host, path)`,
`ClientOpening::with_entropy(template, authority, target, source)`, `ClientRequest::request_size(host, path)` and `emit_request`
take two `&str` that can be swapped, as do the drivers' `connect*`. `ClientOpening::prepare` even unpacks a `Destination` into strings, which are then validated
again by `opening_host` and by `upgrade_get`. Take `Destination` everywhere, store `Authority<'_>` and
`PathAndQuery<'_>` in it (http-core has both), and drop the re-validation and its impossible error paths.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`connect`, `connect_with`, `connect_until` and `connect_over` in both drivers take `host: &str, path: &str`. `Destination` validates exactly that pair, `WsUrl::destination()` makes one, and all these functions build it as their first step. Take `Destination<'_>`. That also stops a `WsUrl` from being taken apart by hand, as the first example in `lib.rs` does.

It still leaves a gap: a `wss` URL can be opened over a plain stream. `Destination` drops the scheme. Keeping an optional required `Transport` in it would let the functions refuse that.

## STR-234 - Smaller axes of the WebSocket engine

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- **`fin: bool`** in `send_text_fragment(text, true)`, `FrameHeader::new(opcode, fin, len)`, `Fragments`, `Streaming`,
  `CheckedHeader`. On the public send path a message guard is better: `conn.start_text()? -> Fragmented<Text>` with `push` and `finish`. That also
  makes `OtherKindInProgress` unrepresentable.
- **`first: Option<MessageKind>`** in `Fragments::new`, where `None` means "a continuation".
- **`FrameHeader`** has all fields public, with `rsv: u8` of which three bits are legal, so every encode is
  fallible. A `Rsv` type and constructors `control(Control, len)` / `data(...)` make `encode` infallible and remove four `CallRefusal`s.
- **The masking key** is `[u8; 4]` in `frame.rs`, `recv.rs` and `send.rs`, and an alias `Mask` in `keys.rs`. As `MaskKey` it could hide itself: `FrameHeader`
  derives `Debug` and prints the key, while `AcceptKey`, a public value, is redacted.
- **Head budgets** are three plain `usize` siblings: `max_request_head` and `max_response_head` in `ClientRequest`, `max_request` in
  `HeadReader`, checked by `HeadBudget::head` and then unwrapped. A `HeadLimit` would keep the proof. The two client setters even return different
  error types (`ConfigError` and `InvalidLimit`).
- **`MessageBytes`, `FragmentBytes`, `QueueBytes`** in `limits.rs` are private wrappers that are unwrapped at the getter, so `room`, `make_room`,
  `pong_fits` and the Tokio admission compare raw `u64`/`usize`. Either let them out or remove them. Mixed `u64`/`usize`
  between sibling limits also forces `try_from(..).unwrap_or(MAX)` at each use.
- **`Tail::pong_at`** is an offset plus one in a `NonZeroUsize`, next to the plain offsets `out_pos` and `data_end`, all rebased by hand. See STR-238.

## STR-235 - Causes of a WebSocket failure that a caller only gets as prose

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- `RequestRefusal::MalformedHead` is an HTTP version, a target form *or* an extension offer. `MissingKey` is missing or repeated, `UnsupportedVersion` is
  missing, repeated or other, `InvalidProtocol` is malformed, repeated or too many (the reason is computed as a `ConfigError` with an index and thrown
  away in `ServerHandshake::numbered`). Also, a *local configuration* error type is the grammar result for *peer* input there.
- `ResponseRejected`: whose fault it was (this end's limit or memory, or the peer) is decided in `error.rs::unverified` and comes out as a
  `&'static str` only. Make it a method that returns an enum, and derive the sentence from it.
- `ConfigError::InvalidExtraHeader` and `ReservedHeader` do not say which header or why. http-core knows both (`UsageError`,
  `ReservedHeader`, `FieldFailure`).
- `ConfigError::InvalidHost` also means "the Host allowlist is empty" (`Authorities::parse`), although the sibling case has `EmptyProtocols`.
- `Upgrade::recover` turns a wrong type into `io::ErrorKind::InvalidInput`. No I/O takes place. Return `WrongUpgradeState`.

## STR-236 - Give the engine the time, and let the drivers use the public API

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`feed`, `poll`, `close` and the sends do not take `now`; only `on_time` does. Everything else in `conn/timers.rs` reconstructs what the engine was not told:

- `Reader::arrived`, "input arrived that the clock has not noted yet"
- `Generation`, a toggled bit so that the clock can tell a new unit from the old one between two samples, and `Reader::observe_progress`, which resets it
- `Lookahead`, an `AtomicU8` in a sans-IO state machine, so that `next_deadline(&self)` can cache a scan of the buffered frame boundaries
- `ProgressTimer` with a matching `seq`, `next_close` as a projection, `Plan` with "close is projected but only the armed clock may end"
- `start_ending` at ten call sites (CON-135)

And the drivers, which do know the time at every step, get in by a second door: `tick`, `record_input`, `before_read`, `check_progress`, `start_ending`, `ending_expired`, `close_deadline`, `start_driver`, `last_sample`, `output_stalled`,
`write_overdue`, `write_end`, `output_deadline`, `give_up`, `expire_transport`, `transport_end`, `transport_broken`, `closed_by_peer`, `close_timeout`, `withdraw_pong`, `release_buffers`, `holds_input`, `poll_message`, `poll_into`, `poll_close_search`.

This is not only untidy. The comment on `check_progress` says that `on_time` would be *wrong* after an event, since an application that was slow between two buffered events is not an idle peer. A user of the public sans-IO API has
only `on_time`. So the published engine cannot do what its own drivers do, and most of the engine's tested behaviour is tested through a door that users do not have.

Direction: `feed(now, bytes)`, `poll(now)`, `close(now, ..)`, `output_advanced(now, n)`, and one `next_deadline()`. The reader records when a unit started in the unit itself (`Streaming { since, .. }`, partial header `since`), so progress needs no
generations. The close timer is part of `Phase`. "What waits in the buffer is not the peer's delay" becomes a rule in the engine instead of a protocol between it and the driver. I would do this as a rewrite of `conn/timers.rs`, `conn/lifecycle.rs` and the `Reader`
bookkeeping together with `driver/`, not step by step. The size test (`Connection` at most 512 bytes) is what motivates `Point([u8; 8])` and the `u8` generations. With this state gone there should be more room, not less.

## STR-237 - Split a `straumr-ws-core` out of straumr-ws

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`straumr-http-core` / `straumr-http` already show the shape. Core: `frame`, `close`, `message`, `prepared`, `limits`, `conn/`, opening for both roles, policy, URL. It needs no `socket` feature of straumr-time, no features of its own, and no `IoFailure`,
`Interruption`, `DriverAborted`, `Epoch`, `locks` or `tuning::{TURN, SEARCH_*, STACK_READ}`. The gain is that STR-236 stays true: a `pub(crate)` shortcut from the driver into the engine no longer compiles. Two smaller gains: straumr-server and others that only need
`AcceptPolicy::upgrade` do not get the drivers, and the deferral of reports in `reports.rs`, which exists because an engine can run inside a Tokio turn, moves out of the engine. If the engine returned its reports instead of
sending them (a small queue, or a field of the outcome), the thread-local in `reports.rs` would not be needed at all.

If a crate is too much, a `mod engine` that exports nothing `pub(crate)` beyond its public API gives most of it.

## STR-238 - The two halves of `Connection` do not follow its real parts

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- `Session` (phase, limits, endpoint, id, *and the reader's `allocation_failed`*) sits inside `Writer`. So the reader's functions take `&mut Writer` to learn the limits, to fail, and to note that *input* could not grow. `Connection::limits()` is
  `self.writer.session.limits`. Make it `Connection { input, output, session }`, and let `Sender` borrow `output` and `session`.
- `Encoding<'a>` exists only to put `OutputQueue` and `Session` back together for each call. With the above it goes.
- `OutputQueue` holds one byte buffer and three offsets whose meaning ("everything behind `data_end` is automatic", "the Pong is last and untouched") is spread over `Tail`, `Encoding` and comments. Name the parts: the caller's bytes, then a bounded automatic
  tail with `written: Option<..>`, `ping`, `pong: Option<Reply>`. Keep the Pong as a *payload and mask* until it is about to be lent in `output()`. Then replacing it is an assignment, withdrawing it is `None`, `DeferredPong` and `pong_at` become the same field, and there is
  no compaction arithmetic for it.
- `poll_inner` is a 270-line function over `Delivery`, `Parsed`, `Lent`, `Streaming` and `Reassembly`, followed by four translations into `Event`, `Message`, `Received` and `Polled<T>`, with three `unreachable!` for combinations that the types permit. Let the
  parser return one internal `Received { Data(Handle), Control(..), .. }`, where the handle can `borrow`, `take` or `swap_into`. The public counterpart is `Event::Text(TextMessage<'_>)` with `into_vec(&mut Vec<u8>)`. The borrow checker then enforces what `InputWindow::lent` does by hand,
  revoked at six sites, and `detach_message` with its "returns `None` if input was fed since" goes away. A failed copy need not end the connection either.
- `Message`, `Received`, `Event`, `Polled` repeat the same five cases. `Received` is `Message` with `MessageKind` in place of the data. One generic enum covers it.

## STR-239 - Three generations of opening API per role

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

| | one call | whole buffer, resumable | new bytes only |
|---|---|---|---|
| server | `accept`, `ServerHandshake::from_head` | `HeadReader`, `Acceptor` | `ServerOpening` |
| client | `ClientHandshake::verify_head` | `ResponseReader` | `ClientOpening` |

The middle column causes `HeadReadError::BufferShrank`, `Progress`, `UpgradeHeadScan::follow`, `reset`, and the long warnings about quadratic work. The rules after the end differ: `ServerOpening` repeats its error, `ClientOpening` forgets it and says `Error::Closed`,
success is `HeadReadError::Accepted` on one side and `Error::Closed` on the other. `ClientOpening::feed` returns the *driver's* `Error`, with its I/O variants, from a sans-IO type. `ServerOpening::reply` has an `unreachable!` for the two variants that it cannot get.

Keep one resumable form per role, fed with new bytes and symmetric in its outcomes, plus the parsed-head functions (`from_http`, `verify_http`) for HTTP layers. Delete `HeadReader`, `ResponseReader`, `Acceptor`, `HeadReadError`, `Progress`. `accept(bytes)` can stay as a
thin wrapper for tests and examples, if anybody wants it.

## STR-240 - Files and types of the WebSocket engine in the wrong place

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- `straumr-diagnostics` owns the domain types `Role` (`WsRole`) and `PolicyRefusal` (`WsRefusal`), and this crate re-exports them as its public API. The telemetry vocabulary should follow the protocol, not define it. Own both here and convert at the report.
- `url.rs`: `Endpoint` ("what the server knows about its public endpoint") is server policy. It also has the same name as the private `conn::Endpoint`, which means the role with its masks. `Scheme { Ws, Wss }` is a third copy of a two-valued axis next to http-core's
  `Transport`, `Scheme` and `WebScheme`.
- `error/opening.rs` has the server's refusals, the client's rejections, configuration, URLs and a reader's misuse. Each belongs with what returns it. `refusal.rs` is the *client's* view of a refused opening, `upgrade.rs` is the *server's* HTTP adapter, and `fields.rs`, `head.rs`,
  `grammar.rs` are all openings. Put them under one `opening/` with `client/`, `server/` and shared parts.
- `keys.rs` joins masks for frames with the nonce and accept value of openings. `memory.rs` has `append_head`. `keepalive.rs` has `Epoch`, which only drivers use. `limits.rs` has `HeadBudget`.
- `Limits::send_ahead` ("Tokio send-ahead") and `Limits::close_search` are settings of the drivers in the engine's budgets, though the engine never reads them.
- Meanwhile the write timeout is outside `Keepalive`, so `ConnectionSettings` has to join limits, keepalive and write timeout, and `with_limits`/`with_keepalive`/`with_write_timeout` are written three times (`Connection`, `ClientRequest`, `AcceptPolicy`). Make the settings public as one value:
  `Connection::server(options)`, `AcceptPolicy::with_connection(options)`. `Connection` then needs no builders that also have to define what they mean on a live connection.
- `prepared.rs`: four constructors come from "default limits or not" times two kinds, two more from "fallible or not". `PreparedMessage::new(Data, FrameSize) -> Result` would do.

## STR-241 - The budget rule is enforced by reading source text

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`tests/budget_audit.rs` searches the source for a list of growth calls (`".push("`, `"preference)?.into()"`, ...) and requires a `// budget: name` comment for each. It proves that a comment exists, not that a budget holds, as its own header says. It also shapes the code:
`Refusal::new` and `grammar.rs` carry a comment on nearly every line. `memory.rs` is most of the way to doing this with types: `WipedVec::extend_from_slice` cannot grow, `replacement` is the only fallible allocation. Finish that: a `Bounded` buffer that is created with its limit and can grow
only through one method, private constructors, and `clippy.toml` `disallowed-methods` for `Vec::push` and friends in the engine. The text scanner can then be deleted. `try_reserve` for peer-driven sizes is then a property of one function.

## STR-242 - Tests of the WebSocket engine

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- `conn/tests/*` and `tests/suite/*` cover the same subjects, divided by whether a test needs private access: closing in `conn/tests/ending.rs` and `suite/closing.rs`, timers in `timing.rs` and `keepalive.rs`, storage in `storage.rs`, `reassembly.rs` and `backpressure.rs`. Most private access is to the driver's
  door (STR-236), so STR-236 lets most of it move to one place.
- `suite/backpressure.rs` also holds the tests of `poll_split`, `detach_message`, `PreparedMessage`, `Stats`, `wipe`, `release_memory` and `retain`. `suite/attacks.rs` groups by motive and repeats rules tested elsewhere (origins, unmasked frames, timeouts, UTF-8).
- `opening_responses.rs` mixes the sans-IO `ClientOpening` with socket deadlines, TLS peers and the dialler. `refusals.rs` tests only drivers.
- Test frames are built by `masked` in `conn/tests.rs`, with the crate's own encoder, and by `raw`/`client_frame`/`server_frame` in `tests/common/mod.rs`, independently of it. The independent one is the better oracle, but unit tests cannot reach it.
- `straumr-test-ws` is one function of about fifteen lines. With a core crate, move `tests/common` (builders, `Ev`, `drive`, `split`) into it and it becomes useful to the fuzzers too. Without that, it hardly earns a crate.
- `tuning.rs::settings_guide` checks numbers in a document outside the crate from a unit test in `src`. It belongs to the workspace tests.

## STR-243 - Defaults of `AcceptPolicy` that a driver could decide better

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`AcceptPolicy` accepts any `Host` by default, and `Endpoint::BehindProxy` is the default, so same-origin compares no scheme unless asked. Both are documented. For a server that accepts a raw TCP or TLS stream itself, the driver knows the transport and could set it.

## STR-244 - `ReadFeedback::Failed` has three meanings, and everyone re-derives them

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

It means a fatal error, an `Interrupted` attempt, or "hand control back" (recalled or deferred). What one read meant is decided in:

- `ReadFeedback::of`, which has to special-case `is_recalled` *into* `Failed`
- `read_interrupted`, `heard` and `unless_due`
- `take_in`, three separate matches
- `exchange`, which turns the typed `Exchanged::Deferred` back into `Failed(deferred())`
- `both_ways`
- `Driver::read`

`unless_due` even manufactures a deferral error so that `heard` can recognise it two lines later.

Proposal: classify once, where the stream is called, into

```
enum ReadOutcome { Bytes(n), Eof, Silent(StreamTimeout), Due, NotHeard, LossNews, HandBack(HandBack), Failed(io::Error) }
enum HandBack { Recalled(io::Error), Deferred(io::Error) }
```

Nothing after that looks at `ErrorKind`.

## STR-245 - `Attempts` is a protocol disguised as a bag of flags

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

It has thirteen fields: `wait, call, latest, last_output, shutdown, stuck, wrote, read, begun, cut, receiving, flushed` plus `bounded` inside `wait`. The pumps write `begun`, `cut`, `shutdown`, `stuck` and `latest` directly, and the driver reads them back. A pump that forgets one compiles. Consequences:

- `Request::Wait` means "wait for a wake or this time" to Tokio and "exchange stuck output for input" to the blocking pump, which ignores the time. The error it needs travels separately in `stuck` or `latest`, hence `unreachable!("an exchange follows a write that timed out")`.
- `pump` needs `unreachable!("only `shutdown` ends the stream")`.
- `bound(.., Way::Read)` is used for `Request::Shutdown`, and the `WritePolicy` is then overwritten. `Way` here means "which timers apply", not a direction.
- `driver/tests.rs` writes `send.latest = LatestWrite::Pending` by hand, so it tests a third imitation of a pump.

Proposal: requests carry all that is needed, and completions carry all that is owed:

- `Request::{Write, Flush, Read{plan}, Exchange{no_room}, EndOutput, Sleep{until}}`, each with its `Limit`
- `Completion::Output { op, begun, result: OutputOutcome }`, with `OutputOutcome::{Accepted(n), Flushed, NoRoom(NoRoomBy), Interrupted, HandBack, Failed(e)}` and `NoRoomBy::{Timer, Stream(e), Pending}`

`cut`, `begun`, `latest`, `stuck` and `last_output` then stop being shared state.

## STR-246 - "Blocking or polled" is a runtime flag, and in the opening it is guessed

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`turn.is_blocking()` is tested eleven times in the supposedly neutral core (`output.rs`, `receive.rs`, `teardown.rs`), so the "shared" driver is two algorithms interleaved. `finish` and `end` are the same teardown written twice for the two modes. In the opening the mode is inferred: `io.cutoff().is_none() && is_timeout(&e)` means "this is a blocking stream". `OpeningIo` has six defaulted methods (`allowance`, `cutoff`, `expired`, `lost`, `bounded`, `in_time`) that together encode one of two modes, and nothing forbids a mixture.

Make it a type parameter with associated types. `straumr-tls/src/stream/drive.rs` already does this for the same problem: `trait Port { type Halt; const BLOCKS: bool; .. }`, with `Stop::{Later(H), Failed(e)}`. The WebSocket driver does not use the lesson of the crate below it.

## STR-247 - Whether a stream keeps time is an opt-in that is easy to forget

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`WebSocket::bounded: Option<fn(&S) -> bool>` is set by `accept*`, `connect*` and `dial`, and by the caller for an upgraded stream through `with_bounded_reads()`. Leave that call out on an upgraded server stream, which *is* `BoundedIo`, and the driver silently does not wait for the peer's reason after a failed write. The type knew.

Require `S: BoundedIo` on `blocking::WebSocket<S>` and provide a wrapper `Untimed<S>(S)` whose `bounded()` is false. This removes `with_bounded_reads`, the function pointer, `Mode::probe`, `Mode::BestEffort` and `connect_over`, and makes the weaker guarantee visible where the stream is built.

## STR-248 - Failures of the WebSocket drivers that a caller can only half branch on

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

- **`Interruption` says how to resume, not why.** A stream timeout, a server's recall and a deferral all give `RetryRead`. `is_timeout()` is true for the first two and false for the third. A session that must say goodbye on a recall has to know `straumr_time::is_recalled` and pass it the inner error. Add `Interruption { resume, cause: StreamTimeout | Recalled | Deferred }`.
- **The driver uses the public prose-level test internally.** `e.is_timeout()` decides "retryable" in `deliver`, `handshake`, `finish` and `end`, although `turn.interrupted` had just built a typed `resume`. Use the typed value.
- **`WsError::OutputFull` means three things:** a message that can never fit, a queue that is full now, and, in `Shared::check_reservation`, "a previous `start_send` is still parked". Only the first is final. Split into `TooLarge { size, limit }` and `Busy`.
- **A missing Tokio runtime** is `DialError::Connector(InvalidRequest::Runtime)` in `dial`, an `Error::Io` with operation `Other` in `accept` and `connect`, and a panic in `from_upgraded`. One typed variant, please.
- **`DialFailure.connection`** is a `ConnectionId`, but `Connection::id()` returns `u64`, and `Report::send(connection: u64)` documents zero as "none". `Id` is the same type. Use `Id` and `Option<Id>` and delete `ConnectionId::inherited` from this path.

## STR-249 - Smaller axes of the WebSocket drivers

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

- `TokioIo(&mut S, Cutoff, usize)`: a bare tuple whose last field is a poll budget.
- `Turn::watch_read` returns `(Poll<..>, bool, Option<io::Error>)`. The bool re-encodes `Asked::PutOff` one line after matching on it.
- `Wakers::finish(side, own: bool, other: bool)`.
- `both_ways` turns `OutputOp` into `flush: bool` and then back into an `IoOperation`.
- `handshake_done: bool` crosses four layers. See CON-071.

## STR-250 - One WebSocket driver from the first byte to the last

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`ClientOpening` and `ServerOpening` are sans-IO already, and `Driver` is a request/completion machine already. Join them:

```
Session = Opening(ClientOpening | ServerOpening) -> Open(Connection) -> Ending -> Over
        | Refusing(response, RefusalDrain) -> Over
```

It asks for `Write`, `Flush`, `Read`, `Exchange`, `EndOutput`, `Sleep` or `Done`, each with its limit. There are two executors, one blocking and one polled, and each is the only place in its driver that touches a stream.

What goes away: `OpeningIo`, `RefusingIo`, `By`, `Mode` with its `cfg(test)` variant, `TokioIo`, `permit`, `within`, `complete`, `Listen`, `Cut`, the second read loop, and the second refusal drain. `DialIo` shrinks to its real job, the single polite close on drop, and even that needs only "is anything unflushed", which the session knows. BUG-098, BUG-099, BUG-101, BUG-102, CON-142, BUG-099, BUG-102 and CON-144 disappear rather than being fixed one at a time. Everything is testable with a scripted sequence of completions, and cancellation safety follows, since a poll holds no state.

Within the open phase, replace the `is_blocking()` branches with a mode type (STR-246), so that `finish` and `end` become one teardown whose order comes from the engine (CON-134).

The alternative is to follow TLS and write the rules once against a `Port`. I prefer requests here, because the Tokio halves must give the core back between operations. The two crates should still share vocabulary: `Stop`, the outcome enums and the output-end machine.

## STR-251 - `dial/blocking.rs` belongs below this crate

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`Stream` turns an async `Duplex` into a `BoundedIo` that blocks. Apart from `OutputEnd` and `Connected`, nothing in `Wakes`, `Woken`, `wait`, `attempt`, `until`, `output`, `Read` or `Write` knows about WebSockets. Any blocking protocol over a connector would need it. Move it to `straumr-time` as `Blocking<D>`, built on the shared loop from CON-143. `Relay` in `dial/tokio.rs` is generic too and belongs beside `CallerWaker`.

## STR-252 - `Punctual` points the dependency the wrong way

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`Punctual` and its sealed trait live in `straumr-ws` and are implemented there for `straumr_tls::TlsStream`. That is most of the reason for the feature `tls`. The other uses are `Error::tls` and the list in `known`. The server's upgraded stream cannot implement it at all, so its users must find `shutdown_with(Stream::close)` and `with_bounded_reads()` by reading.

The trait answers transport questions: end the output of each layer, end the socket's, discard below TLS. Put it in `straumr-time` as `EndOutput: BoundedIo`, reporting `OutputEnded` (CON-071), and let `TimedSocket`, `TlsStream`, the server's `Stream` and `Blocking<D>` implement it. If it stays closed to outsiders, use a hidden token rather than a private module.

`shutdown()` then works on upgraded server streams, and a wrong pairing can no longer be written.

## STR-253 - The blocking opening cannot be given a clock

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`accept_until` and `connect_until` take a `Deadline` on the system clock, where the Tokio forms take a `Cutoff`, and the comment on `By` says why nobody can give another. But `TransportWaits::until` already projects any `Cutoff` onto the stream's clock, and `blocking::dial` relies on that. As it stands, a WebSocket opened by `blocking::connect*` or `accept*` always keeps time by the system clock, and the only way to test the code is the `cfg(test)` variant `Mode::Scripted`. Take `&Cutoff` in both drivers. The connection inherits its clock, as in the Tokio driver.

## STR-254 - Files of the WebSocket drivers that do several jobs

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

| File | Holds | Suggested split |
|---|---|---|
| `blocking.rs` | 150 lines of guide, sealed trait, pacing, pump, exchange, public type, tests | `blocking/{socket, pump}.rs`; trait and pacing leave (STR-252, BUG-102) |
| `tokio.rs` | guide, `Side`, `Turn`, `Timer`, `Core`, pump, `Item`, public types, two macros, a long test | `tokio/{core, turn, timer, handles}.rs`; `Item` to the engine (CON-133) |
| `tokio/split.rs` | the split, but also `Access::poll`, the execution loop of the *unsplit* socket | `tokio/checkout.rs` for the loop, `split.rs` for halves and `Admission` |
| `dial.rs` | configuration, preparation, attempt, two error types, a shared test stream in the middle | `dial/{config, attempt, error}.rs` |
| `driver/opening.rs` | client opening, server opening, refusal teardown, transfer loops, a test | dissolved by STR-250 |

`WebSocket` with `Access::Whole` and the halves with `Access::Split` also store the same things twice: `Core::refusal` and `Parked::admission`, `Core::panicked` and `Parked::panicked`. If the whole socket always sat in the shared cell, uncontended, `Access`, the two `set_keepalive` paths and `Core::refusal` would merge. Its price is one uncontended lock per poll, which should be measured before deciding.

## STR-255 - The two public drivers have drifted apart

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

| | Blocking | Tokio |
|---|---|---|
| Send argument | `&Message` | `impl Into<Message>` |
| Queue without flushing | `queue_message`, `queue_prepared`, `queue_*_fragment` | `feed` only |
| Prepared message | queue only | `send_prepared` |
| Fragments | yes | no |
| `release_memory`, `get_mut` | yes | no |
| `stats`, `state`, `limits` | through `connection()` | through `connection()`, and by copy on the halves |

Nothing suggests that these differences were chosen. With an `Outgoing` type (CON-133) both drivers offer `feed(impl Into<Outgoing>)`, `send` and `flush`, and the list lives in one place.

## STR-256 - Tests of the WebSocket drivers follow the history of the files

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

- **About forty hand-written scripted streams** in this crate's tests: `Script`, `Deadline`, `Late`, `Slow`, `SlowRead`, `Unflushed`, `Eager`, `Broken` (five of them), `Lost`, `Observed` (two), `Says`, `Fails` and more. Many differ in one line. `devtools/fuzz-ws/src/line.rs` already has what they approximate: one scripted line with sync and async traits, virtual time, faults, and a numbered record of calls. Move `Line` and `Virtual` into a test-support crate and use them in both.
- **Contract tests are written once per driver.** `last_answers.rs` covers the blocking one, `async_driver/closing.rs` the other, and `opening_responses.rs`, `failed_writes.rs` and `refusals.rs` each contain both in different styles. The divergences above sit in the gaps. `suite/transcript.rs` and `close_after_disconnect_checks_the_buffered_stream` show the better form: one scenario, both adapters, same expectation. Make that the default, as a table of scenarios.
- **Names mislead.** `suite/backpressure.rs` tests only the engine's output budget, while driver backpressure is in `blocking_driver/backpressure.rs` and `dial/backpressure.rs`. `suite/async_driver.rs` loads `../async_driver/*.rs` through `#[path]`, so one module is spread over two directories.
- **Unit tests sit in the middle of production files**: `blocking.rs` (two), `dial.rs` (three plus the `Says` stream), `driver/opening.rs`, `tokio/handshake.rs`. `Says` is a `cfg(test)` type at module level in `dial.rs` because two sibling modules use it.
- `tools/autobahn.rs` is a peer for an external test suite declared as an example of a published crate. It belongs in `devtools/`.

## STR-257 - The PAC script source

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

The most valuable one. A script location is a `String` from the settings to the engine:
`PacSource::Location(String)`, `Source::Location(String)`, `Source::Apple(String)`,
`Loaded::load_named(&str)`, `wpad::Location { url: String }`. Whether it is usable is
asked again at each step (CON-148). The backend that will run it is not in the type either:

- `Session::evaluate` in `system/winhttp.rs` treats every source that is not a
  `Location` as automatic detection (`_ => None`). Only `ScriptKind::select`, elsewhere,
  keeps a `Source::Text` from silently becoming WPAD.
- `load_source` in `pac/script/load.rs` has two `unreachable!` arms for sources that
  belong to another engine.
- `Engine::evaluate` recomputes `source.kind().backend()` and matches it against `cfg`.

Proposed: `ScriptLocation` (parsed, private fields, constructors that say who named it:
`configured`, `leased`, `guessed`), and one source enum per backend:
`PortableSource { Text, Location, Search }`, `WinHttpSource { Location, Detect }`,
`CfNetworkSource { .. }`. Choosing the backend is then the conversion, and it happens
once.

## STR-258 - `SystemSettings` permits states that mean nothing

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

Public fields `auto_detect: bool`, `source_problem: Option<SettingCause>`,
`pac: Option<PacSource>`, `proxies`, and the hidden
`apple_discovery: Option<Result<String, ()>>`. An application can set
`source_problem` beside a script, and then the script is asked and the problem shows
only when it is not there. `apple_discovery` is compared by `PartialEq` but absent from
`Debug`, and `Err(())` carries a failure without saying which.

Proposed:

```rust
enum Configured { Unreadable(SettingCause), Usable(Settings) }
struct Settings { discovery: Option<Discovery>, script: Option<Script>,
                  manual: ManualProxies, bypass: Bypass }
```

with `Discovery::{Search, Found(ScriptLocation), Unreadable}`. That also fixes BUG-106 by
construction.

## STR-259 - Which vendor's settings these are is spelled in five types

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

One fact, "which vendor's settings are these", is spelled as `Origin`,
`proxy::Vocabulary`, `bypass::Dialect`, `SettingsHelper`, and in the diagnostics as
`ProxySettingsOrigin` and `ProxyHelperQuery`. Each reader pairs them by hand:
`gnome.rs` names `Origin::Gnome`, `Vocabulary::GSettings` and `Dialect::GSettings` in one
function. Any mismatch compiles. `Vocabulary` even mixes vendors with the
syntaxes `ProxyUrl` and `Pac`, and has `CfNetwork` and `MacOs` as separate values with
identical rows.

Proposed: a descriptor per vendor (`Vendor { origin, schemes, bypass syntax }`), and
readers that build through it, so `set_at` needs no vocabulary argument.

## STR-260 - `SlotFailure` mixes two worlds

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`SlotFailure::Variable` can only come from the environment, `Malformed` and `Endpoint`
only from system settings. Consequences: `Resolver::select` needs an
`Error::Internal(Invariant::TableOrigin)` arm, `SystemProblem::slot` drops the variable,
and since the type is public an application can put a `Variable` failure into system
settings. `ManualProxies<F>` or a table that owns its failure type would remove the
invariant and the `unreadable` callback of `ManualProxies::routes`.

`ConfigError::field` is documented as "one of `http`, `https` or `all`" and typed
`RouteSlot`, which also has `Ftp`, and calls `all` `Fallback`.

## STR-261 - Which helper was asked for what

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`process::execute` takes a `HelperInvocation` (with a query) and a `SettingsHelper`
(the program) as separate arguments. The query determines the program.
`posix.rs` maps program to query, `wpad.rs` pairs them by hand, `error/script.rs`
hardcodes `SettingsHelper::Nmcli` for display, and `news.rs` maps program to origin.
Make the query the only input. The arguments of the command belong to it as well.

## STR-262 - Exits of proxy settings helpers

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`classify` in `system/process.rs` knows that an exit is `Vanished`, then flattens it to
`Failure::Exit(code)`. `active_proxy` and `read_with` each run `query.exit(..)` again to
recover it, and `read_with` keeps a `Cell` with the last PID so that it can report the
event later. Return a typed `Vanished` and the cell, the second classification and the
third one go.

## STR-263 - The environment of proxy settings helpers

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`HelperEnvironment { pinned: bool, vars: Option<..> }` encodes four states, and
`vars: None` means "not captured", "no usable PATH" and "discarded because unneeded".
`session` throws the reason away with `.ok()`, and at use it comes back as
`Failure::Spawn(InvalidInput)`, "could not start". Three named states plus the reason
would let the error say "no absolute directory in PATH", which `InvalidInput::HelperPath`
already does for the pinned case.

## STR-264 - Script secrets fall out of the wiped types

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

A PAC location "can hold a login" and "can hold a token" according to the comments on
`Source` and `SystemSettings`. `InternetOptions::pac_url` and `macos::Value::Text` hold it
as `SecretText`, and `PacSource::location` copies it into a plain `String`. From there it
is cloned into `Source`, the cache key, and one or two snapshots, none of which is
wiped. `nmcli::unescape` returns a plain `String` for the same field. The type should
carry it from the reader to the engine. `tests/wipe.rs` has no case for a script source.

## STR-265 - Fact and absence collapsed in public results

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `Resolver::settings() -> Result<Option<SystemSettings>>`: `None` is "the system has
  none" and also "this resolver does not consult the system".
- `Inner::named` returns
  `Result<Result<Vec<Route>, (PacDiscovery, PacUnreachable, Generation)>>`. That tuple
  deserves a name.
- `Snapshot::named: Option<Result<Named, Origin>>`, where `Err` is "unreadable" and its
  value repeats `settings.origin`.

## STR-266 - Flags of proxy discovery

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Scripts` has seven booleans, `Syntax` five and a separator, `PacAnswer.skipped` and
`first_rejected` can disagree since both are public, and `judge(error, hung_up: bool)` in
`pac/script/document.rs` separates an error from the evidence about it, which the error
itself has (`connection_ended_without_input`). `Scripts` disappears with STR-267.

## STR-267 - Compile proxy settings once, then execute and inspect the same thing

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

Today a lookup interprets `Kind`, `Snapshot`, `SystemSettings` and options as it goes,
and three other parts re-interpret them. I would replace that by a pure function

```rust
fn plan(input: &Selected, engines: Engines) -> Plan
struct Plan { bypass: Bypass, stages: Vec<Stage>, issues: Vec<ConfigIssue> }
enum Stage {
    Script { source: BackendSource, if_unreachable: Next, .. },
    Manual { proxies, bypass, implicit_loopback: No },
    Refuse(Error), Direct,
}
```

- `lookup` walks the stages. It is the only code that knows what follows what.
- `validate`, `Debug`, `path_dependent`, `names_https_proxy` and the settings event are
  folds over the same stages. `Scripts`, `may_ask_script`, `Named`, `TableOrigin`,
  `Options::requested_source` and the `debug_assert!` go.
- `Engines` (which backend runs text, locations and searches) is a value, so the plans
  of all platforms can be tested on one host. `ScriptKind::select` and its test already
  want this.
- For live settings the plan is made once for each read and shared by `Arc`.

## STR-268 - One seam for the three PAC engines

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`pac/mod.rs` is the parser of PAC answers, the notice bookkeeping, the choice of
backend, URL admission, the source type and the engine with three bodies spliced by
`cfg`. `Engine::new` takes parameters that exist in some builds, and names them `_` in
others. Suggested:

- `pac/answer.rs`: `parse_pac_result`, `PacAnswer`, `collect`. Pure.
- `pac/source.rs`: STR-257.
- `pac/engine.rs`: a trait or enum with `evaluate(&Source, &Target, ..)`, and
  `engine/portable`, `engine/winhttp`, `engine/cfnetwork`.

`system/winhttp.rs` and `system/cfnetwork.rs` each hold two unrelated things today:
reading settings and running scripts. `native_pac.rs` and `pac/mod.rs` import from each
other's side (`system` uses `pac::{Pac, Source, collect, endpoint}`, `pac` uses
`system::{winhttp, cfnetwork, process, nmcli}`), so `pac` and `system` are a cycle. With
the engines under `pac/engine` the arrow is `resolver -> {pac, system}`, and both use
helpers from a third module.

## STR-269 - Platform predicates in the proxy crate

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

There are 114 lines with a `target_os = "macos"` predicate in the crate, mostly spelled
variants of three facts: "reads a Unix desktop", "fetches scripts itself", "has a native
engine", each with and without `test`. Some leak into the logic: `Pac::Absent` exists
under one predicate, so every match on `Pac` repeats it. Two remedies:

- Gate whole modules, and let variants exist in every build. `expect(dead_code)` on one
  enum is cheaper than a predicate in every match.
- Name the facts once, with a small Rust `build.rs` that emits `cfg(unix_desktop)`,
  `cfg(portable_fetch)` and `cfg(native_pac)`. No C is involved.

## STR-270 - Split `resolver.rs`

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

It has 1130 lines and at least six subjects: `ProxyVariable`, `ProxyConfig` and
`ConfigError`; the plan (`Named`, `Snapshot`, `Scripts`, `Kind`); the resolver; the
options and the builder; `SettingsSource`; and an inherent impl on `Error`
(`settings_summary`) that belongs in `error/`. Children start with `use super::*`, so the
split into files gives no boundary. After STR-267: `config.rs` (explicit and environment
input), `plan.rs`, `builder.rs`, `resolver.rs`, `settings_cache.rs` with the news.

The two halves of news are worth keeping apart: ordered delivery (`queue`, `published`,
`reporting`) is a general mechanism, and "what changed" is about settings.

## STR-271 - Names and homes in the proxy crate that mislead

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `route.rs` has no route. It holds what the connector says afterwards (`RouteTaken`,
  `FailedRoute`, `ConnectError`, `Way`) and belongs to `connector/`. `Route` is in
  `proxy.rs`, the tables are in `routing.rs`.
- `answer.rs` is about waiting for a thread, not about answers of proxies. It belongs in
  `work/`.
- `work/grant.rs` serves only the logins and the connector. It also defines a second
  `Turn` next to `work::Turn`. It should live with `logins.rs`.
- `input.rs` is the process environment, and in half of it the desktop. The desktop part
  belongs to `system/posix`.
- `system::process` is used by `pac::wpad` as well. Helpers (`process`, `nmcli`,
  `HelperEnvironment`) are a module of their own. There are two types called `Variables`,
  one of wiped values and one of plain ones.
- `bypass::Prefix` is shared with the PAC function `isInNetEx`. It and `HostPattern`
  form an address-and-host matching module with `glob.rs`.
- `work::told_after` is about the delivery of diagnostics, not about work. It would fit
  beside `straumr_diagnostics::gather`.

## STR-272 - Generic waiting machinery in the proxy crate

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Board`, `Flight`, `Turn` and `aside` know nothing of proxies.
`crates/straumr-http/src/offload.rs` has its own `Places`, `Place`, shared results and
`QuotaExceeded`. Two crates of one family each maintain an admission queue, a "one
result for all" primitive and "leave the thread behind" rules. One home (straumr-base or
a small crate of its own) would let the subtle parts (wakes without a lock, results
published before the turn is given back, panics) be proven once. `ADMISSION` itself and
the numbers stay here.

## STR-273 - Tests of proxy discovery

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `pac/script/load/discovery_tests.rs` is included with `#[path]` from
  `pac/script/cache/tests.rs` because it borrows that file's fixtures. `cache/tests.rs`
  also holds tests of the worker, of files, of decoding, of `PacScript` and of
  retention, and `cache/tests/execution.rs` tests the JavaScript functions. The cache is
  the subject of perhaps a quarter. A `pac/script/testing.rs` with the server and the
  runtimes would let each test live beside its subject.
- `cache.rs` ends with `#[cfg(test)] use` lines that exist for the child module.
- `tests/parked.rs` is about connections and logins. Nothing in it concerns discovery.
- `tests/http/pac.rs` is mostly about `Resolver::lookup`. Only one or two cases need an
  HTTP client on top.
- Stand-alone `#[test]` functions sit between production items in `system/mod.rs`,
  `system/wininet.rs`, `pac/mod.rs`, `pac/wpad.rs`, `work.rs` and `tuning.rs`.
- WinHTTP's error table in `Session::evaluate` is a closure inside an `unsafe` function
  and can be tested on Windows only. CFNetwork's `judge` is pure and tested everywhere.
  Do the same for WinHTTP.

## STR-274 - A thread for every question to a script

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Shared::find_on` runs `Worker::ask` through `Claim::run`. For an asynchronous caller
that starts a new OS thread for each lookup, whose only job is to block on a channel from
the script's own thread. The reply channel is an `async_channel` and the time limit is an
`Alarm`, so an asynchronous `ask` could be awaited by the caller. What has to survive a
dropped caller is the state change of `Worker` (`Stuck`, `Lost`) and the delivery of the
events. The worker thread can do both, if it returns the turn itself. This removes a
thread start for each PAC-routed connection, and one of the process-wide places.

A related option: expired settings are read while every lookup waits, so on a desktop
once a minute a connection pays for `gsettings` and several starts of `nmcli`. Serving
the old settings during a refresh would hide that. It is a trade, since a proxy that was
just switched off would be used once more.

## STR-275 - The proxy's `Error` is one flat type for five layers

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`error.rs::Error` has about 35 variants: lookup of settings and scripts, dialling, proxy TLS, handshake and login, origin TLS, misuse of the sans-IO API, and one variant that is no failure. Every layer accepts all of them, so the impossible has to be handled:

- `error/stage.rs` rebuilds the missing structure as `Failure::{Lookup, Route, Origin, Invalid, Internal, Timeout}`. `SelectionFailure::new` then maps `Route | Origin` to `Other`, and `route_failure` returns `None` for `Lookup | Origin`. Both arms exist only because the type cannot exclude them.
- `ProxyConnector::tunnel` turns `Opened::Forward` into `Invariant::UnexpectedForward`. `Mode` is a value, so a tunnel-only search cannot promise a tunnel. Two entry points over a shared search, or a mode type with an associated result, removes the invariant.
- **`Error::NotReady` is not a failure.** Its own docs say "Nothing has failed: call `drive` again". It is excluded by hand in `drive::poll_drive`, and needs an arm in `unreachable`, `failure`, `io_kind`, `http_error`, `Debug`, `Display` and `source`. `drive` should return it as `Progress::NotReady(io::Error)`.
- **`Error::Timeout { step: Routes }` is a sentinel.** `Attempt::new` starts in `ConnectStep::Routes`. `Search::failed` recognises an attempt that never began by finding that step in its error, and calls `Policy::unstarted`. Anybody who gives an attempt a better first step breaks the scheduler. The work should end in `enum Ended { NotStarted, Failed(Judged), Reached(Reached) }`.
- `Error::Dial { source: DialError::Expired }` can be built, although the dial path converts it (`Attempt::undialled`). The classifiers disagree about it: `unreachable` says final, `route_failure_cause` says `Timeout`, `ErrorKind::of_dial` says `ConnectTimeout`.

Proposed shape:

```rust
pub enum LookupError { .. }     // settings, scripts, capacity. Discovery owns it.
pub enum HandshakeError { .. }  // refused, socks, login, protocol, closed, io, misuse
pub enum RouteError {
    Dial { .. }, ProxyTls { .. }, Login(..),
    Handshake(HandshakeError), Timeout(Timeout), CannotCarry(..),
}
pub enum ConnectFailure { Lookup(LookupError), OutOfTime, OriginTls(..), Route(..) }
```

`FailedRoute.error` is then a `RouteError`. `ConnectError::route() == None` stops meaning three things at once (lookup failed, no time for the next route, origin TLS could not be set up before a route was chosen). Its `Display` says "no route to the target could be tried" for all three.

## STR-276 - The login of a proxy is two independent options

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Proxy` holds `credentials: Option<Credentials>` and `authorization: Option<HeaderValue>` beside `connect_headers`. Both can be set. The header wins, by a rule repeated wherever it matters (CON-158). For SOCKS the header means nothing (BUG-124). `ConfiguredLogins::apply` fills `credentials` whether or not `authorization` is set.

```rust
enum ProxyLogin {
    None,
    Password(Credentials),
    Header(HeaderValue),     // only over HTTP
}
```

If it is built with the scheme, the wrong pairs cannot exist: `Socks4 { user }`, `Socks5 { user: BoundedUser, password: BoundedPassword }`, `Http { login, connect_headers }`. That also ends the second validation in `Socks5::receive` (`socks_lengths()?` in the middle of a handshake, for a value checked by `with_credentials`).

## STR-277 - A refusal says where it was found, not what follows from it

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`AuthenticationRejected { remembered: bool }` says that the answer came from memory. What a caller needs is whether the login is now blocked, and that cannot be told. A fresh `REFUSED` comes out of `Attempt::judge` with verdict `Refused` (blocked from now on). It also comes with verdict `Unknown` for a custom header, for an exchange that had disclosed nothing, and for a provider's `AuthenticationRejected` before disclosure (not blocked, and the next attempt sends again). Error and verdict are decided in separate arms and travel as a tuple, `(LoginVerdict, Result<Plan>)`.

Make the judgement one value, with the error derived from it:

```rust
enum Judgement {
    Continue(Plan),
    Refused(Refusal),   // Password, CallerHeader, Exchange { disclosed: bool }
    Exhausted,
    NoAnswer,           // nothing that we have fits the offers
}
```

`Error` then carries the `Refusal`, and a machine caller can branch between "ask the user for a new password" and "your header was not accepted".

Related: `Sent::Credentials` stands for both Basic and a disclosed exchange. The comment in `LoginVerdict::judge` ("Basic failed at a proxy that accepts Basic") holds only because `Attempt::judge` returns early for exchanges.

## STR-278 - What is known of one attempt is six separate cells

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`AttemptProgress` has `reach` (lock), `refusal` (lock), `wait` (lock), `tunnel` (`AtomicBool`) and `heard` (`AtomicBool`). `Attempt` has `waiting` (lock). `Running::standing` reads two of them one after the other and needs a paragraph on why a torn read is safe.

- `tunnel: AtomicBool` is "what the proxy is asked for", which starts unknown. It should be `Option<Asked>` with `Tunnel | Forward`.
- `heard` is "answered on this connection" and `reach` is "answered in this attempt". One struct with `ever: Reach` and `here: Reach` says that.
- `Reach` documents that `TlsAnswered` and `ProxyReady` are of different kinds of proxy and never meet, and `ProgressMark::advance` then defines what happens when they do. `enum Reach { NotStarted, Dialing, Plain(PlainReach), Tls(TlsReach), Answered }`, or just an ordered enum with `max`, replaces the hand-written table. (In the present order `max` would be wrong, as `ProxyReady` comes after `TlsAnswered`.)
- A direct route has no progress, so `standing` invents `Reach::Dialing` for it.

One `Progress` behind one lock, with methods `dialling`, `connected`, `first_byte` and `answered`, gives atomic snapshots. It also joins the three places that note that the proxy has spoken: `Heard::poll_read`, `Leg::read` and `AttemptProgress::answered`, each of which sets a different subset today.

`WaitTime::{Allowed, Elapsed}` is the opposite case. Nobody ever looks at which one it is (`duration()` is the only reader), so it is either unused or a check that was meant and never written.

## STR-279 - Whose time limit it was: four vocabularies and three bools

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

| Where | Type |
|---|---|
| `crates/straumr-time/src/clock.rs` | `CutoffSource::{Outer, Added}` |
| `error/dial.rs` | `TimeLimit::{Connector, Caller}` plus `shared_out: bool` |
| `crates/straumr-http/src/error.rs` | `Spent::{Connector, Deadline(..)}` or `None` |
| `crates/straumr-diagnostics/src/proxy.rs` | `Timeout { caller: bool, shared_out: bool, routes_known: bool }` |

`http::connector_error` reads the pair and finds three cases, not four: the connector's own, all of the caller's, a part of the caller's. That is the enum: `Spent::{Own, Caller, CallerShare}`. The diagnostic event has eight combinations of bare bools and should carry the same enum, and "no routes yet" or "routes known" as its variant.

## STR-280 - Coverage is an enum on the outside and a bool inside

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`network::Coverage::{Partial, All}` is public. `Dial::trying` turns it into `News::Peer { all_tried: bool }`, `Attempt::peer(all_tried: bool, ..)` and the HTTP crate's `DialWait::Peer { all_tried: bool }`. Move `Coverage` to `straumr-http::socket` beside `DialWait` and use it all the way. `News` is `DialWait` with a time added, plus one variant (`Asked`) that is handled exactly as `Peer { all_tried: true }`. `struct News { wait: DialWait, left: Duration }` would do.

## STR-281 - The `Network` contract is prose

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

An implementer has to call `Lookup::asking` or `Dial::trying` before each try, `waiting_here` when it waits locally, and stop calling `trying` after a local failure. Forgetting it compiles and has an effect far away: an unreported silence counts as local, and no further route is tried (the case "unreported" in `tests/suite/network.rs`). Let the type carry it: `Dial::attempt(coverage) -> Result<Trying, DialError>`, where the guard is the statement that the peer is waited for and its drop goes back to local. A local failure can consume the `Dial` into a form without `attempt`.

`Found::Addresses` and `Found::Endpoints` differ only in whether the port in the list counts, and that rule is resolved in `Attempt::lookup`, with an exception for SOCKS. Return `Vec<IpAddr>` in the one and `Vec<SocketAddr>` in the other, and the first can have no wrong port.

## STR-282 - `Assessment` reports a fact that is not there

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Forwarded::response` returns `Assessment { dispatch, result }` for every status. For anything but 407 the dispatch is filled with `Sent(ForwardLogin::Anonymous)`, which is false for a request that had a login. `Prepared::response` keeps that out of the diagnostics by testing the status again, and tests it once more for `refusals`. `enum Heard { Passed, Challenged { dispatch, error } }` says it once.

## STR-283 - The scheduler works on parallel vectors of indexes

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`ProxyConnector::open` builds `routes: &[Route]`, `choices: Vec<Choice>`, `Tunnels::through: Vec<bool>` and `order: Vec<usize>`, all joined by position. `Search` wraps the index in `Position` once inside, but `DownList::order` still returns bare `usize`. Build `struct Candidate<'a> { route: &'a Route, place: ProxyRoute, login: Choice, asked: Asked }` once and pass a `Vec<Candidate>`. `report::place`, which rebuilds the `ProxyRoute` with an `unwrap` at each use, goes away too.

## STR-284 - Login state allows combinations that mean nothing

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`logins::Login` is `state`, `doubts`, `not_before`, `holder`, `turns`. Doubts, a pause and a holder make sense only for `Unknown`. `enum State { Unknown { doubts, not_before, holder }, Proven, Refused }` makes a proven login with a backoff impossible, and would shorten `wait`, `Permit::drop` and `is_needed`. `Login::pass(Option<u64>)`, which compares two options so that `None == None` also clears, becomes a method on the holder.

## STR-285 - SOCKS numbers

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`handshake/socks.rs` uses literals for method (`0`, `2`, `0xff`) and address type (`1`, `3`, `4`). The address type is decided in three functions: `request` writes it, `needed` maps it to a length, and `receive` lists the valid ones. `needed` ends in `total - self.buf.len()`, which does not underflow only because `receive` has already rejected unknown types at the fourth byte. An `AddressType` with `parse` and `reply_len` removes the dependency.

## STR-286 - Outcomes of a proxy that a caller cannot branch on

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `ProxyRouteFailure::Authentication` covers a refused password, a login provider that broke, an exhausted nonce count, and "no login configured" (`RouteFault::Login`). An operator cannot tell a wrong password from a broken SSPI.
- `InvalidInput` mixes what the caller configured, what a target cannot be, and `SspiTokenLength`, which is about a token of the proxy. `SelectionFailure` maps everything but `EmptyRouteList` to `InvalidTarget`.
- `UnsupportedFeature` mixes configuration (`SocksPath`), route against target (`Ipv6ThroughSocks4`), the caller's `Network` (`BlockingStream`) and the proxy (`NtlmWithoutUnicode`). See BUG-123 and BUG-125.

## STR-287 - The protocol is a crate of its own that nobody has cut out

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`handshake*`, `auth/*`, `secret.rs`, `drive.rs` and `util.rs` are a sans-IO engine: bytes in, bytes out, no sockets, no routes. It has its own public API (`Handshake`, `Step`, `drive`), its own fuzz targets and its own test file. Yet whoever wants only that depends on `straumr-http` with its client, because `error.rs` imports `SafeDebug`, `TlsPeer` and `DialError` from it. `straumr-http`, in turn, has to name `SocksReply`, which therefore lives in **`straumr-time`**, a crate about clocks.

Cut `straumr-proxy-protocol` (or a module that obeys the same rule):

- contents: the handshake engine, the login schemes, `Nonces`, the secret buffers, `Proxy`, `ProxyAddress`, the target endpoint, `SocksReply`, `HandshakeError`
- depends on `straumr-base`, `straumr-crypto`, `straumr-http-core`, `straumr-diagnostics`
- both `straumr-http` (for `ErrorKind::Socks`) and `straumr-proxy` depend on it. `straumr-time` loses `socks.rs`. If one more crate is unwanted, `straumr-http-core` is a better home for `SocksReply` than a clock crate.

A test of the cut is that the public API becomes complete. Today `drive` is public, but `before_write`, `needs_credentials`, `sends_credentials` and `share` are crate-private. So a driver written from outside, for its own async I/O, cannot know that `Step::Login` is about to use the password, nor recheck a head before writing it. `Observation::release_turn` is the reverse: a public field that only the connector's own permits can use. Replace the four optional fields and bools of `Observation` by an event: `ProxyAnswered(Reply)`, `Judged(LoginVerdict)`, `PasswordDone`, `NeedsMore`.

## STR-288 - Modules of the proxy crate that depend on each other in circles

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `connector` uses `forward::{Mode, Forward}`, and `forward` uses `ProxyConnector` (`Mode::prepare`, `Forward::admit`).
- `http` uses `forward::adapter`, and `forward::adapter` uses `http::{connector_error, http_error}`.
- `auth/basic.rs` adds methods to `Proxy`. `proxy.rs` uses `auth::Credentials`, and `auth/credentials.rs` uses `Proxy`, `Route` and `Scheme`.
- `logins` uses `forward::Writing`, and `forward` uses `logins::{Permit, sending}`.
- `connector::attempt` and `connector::network` refer to each other (`WaitSink`, `Report`).

`forward.rs` is where most of them meet, because it has three jobs: whether to forward (a routing rule), a login held over a request (login code), and a watched stream (I/O). Split it that way: the rule to `route/eligibility`, `Admitted` and `Forwarded` to the login side, `Watched` to the streams.

## STR-289 - `connector.rs` does five things

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

1. the public builder and its docs
2. process-wide sharing and `FirstTrust`, a generic "initialise once, retry after failure" cell with nothing about proxies in it. It belongs in `straumr-base`, or with `SystemTrust` in `straumr-tls`
3. inspection (`settings`, `validate`, `prepare`, `check`)
4. the entry points and the reporting to the observer
5. `find` and `open`

It is also the import list of its children: `connector/dial.rs` and `connector/destinations.rs` begin with `use super::*`, so `connector.rs` imports `Socks5Reply`, `bare`, `Reach` and others that it does not use itself.

`connector/dial.rs` does not dial: it is a whole route, from login to TLS to handshake. The dial is `Attempt::dial`, in the file about time. `connector/attempt.rs` holds shares of time, the wait state machine, name lookups, the dial, and the evidence about the proxy.

## STR-290 - Proposed layout of the proxy crate

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

```
straumr-proxy-protocol
  endpoint/   proxy, address identity, login value
  handshake/  connect, socks, driver
  login/      challenge, basic, digest, nonces, ntlm, sspi, provider, policy
  secret, error

straumr-proxy
  discovery/  (the other reader's scope)
  connect/
    config       builder and settings, behind one Arc
    shared       process-wide connector
    search       scheduler
    policy       order, budgets, stop rule. Pure, and also what `check` runs
    attempt      time and what is waited on
    progress     evidence of one attempt, one lock
    route        one route: login, dial, TLS, handshake
    destinations
    verdict
  memory/     logins (with turn and board), down
  network/    trait, SystemNetwork, wait reports
  stream/     tunnel, blocking tunnel, unclaimed, watched
  http/       connector, forwarding, ways, error mapping
  error/      lookup, route, connect, nature, diagnostics
```

`work/grant.rs` is used by `logins` and `connector/job` and by nothing in `work`. It belongs to `memory/logins`. `work/board.rs` serves both sides and is generic, so it could go to `straumr-base` beside `wakers`.

## STR-291 - Names of the proxy crate that mean several things

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

Reading this scope was slowed more by names than by logic. Within these files:

- **Attempt**: a login on a connection (`auth`), and a route being tried (`connector`)
- **Plan**: an answer to a challenge (`auth`), and a time budget (`connector`)
- **Turn**: the right to try a password (`work/grant`), and a route's part of the time (`search`), in the same directory
- **News**: a login verdict (`auth`), a wait report (`network`), settings (`resolver`)
- **place**: a route in diagnostics (`report`, `Way`), and the host and port of an origin (`down`)
- **Phase**: of a handshake, and of a wait
- **Lookup**: a request to the network, and a class of error
- **Progress**, `ProgressMark` and `AttemptProgress`: three unrelated types
- `Shared`, `Inner` and `State`: several each

Suggested: `LoginStep` and `RouteAttempt`, `Answer` and `Budget`, `PasswordTurn` and `Slot`, `OriginKey` and `RouteLabel`.

## STR-292 - Tests of proxy connections

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `tests/suite/` is one binary whose modules pull further files from `tests/http`, `tests/network` and `tests/tunnel` through `#[path = "../..."]`. The split of directories is an accident of how the binaries were merged. Moving them below `tests/suite/` removes ten `path` attributes.
- The grouping is by fixture (real sockets, or a fake network) and not by subject. So SOCKS address retry is in `tunnel/socks.rs` and `network/socks.rs`, forwarding in `http/forwarding.rs` and `network/forwarding.rs`, and logins in `suite/logins.rs`, `tunnel/login.rs`, `network/forwarding.rs` and `src/logins.rs`. Somebody who changes a login rule has to know four places. Group by failover, time, logins, SOCKS, forwarding, proxy TLS and goodbye.
- `Network` is implemented by hand in `suite/network.rs` (`Fake`, `Around`), `suite/goodbye.rs`, `suite/established.rs`, `tunnel/socks.rs` (two), `parked.rs`, `diagnostics.rs` and `wipe.rs`, most with a scripted `AsyncRead + AsyncWrite` of its own. One scripted network with scripted peers, in a `straumr-test-proxy` crate beside the other `straumr-test-*` ones, would replace most of them and be of use to the WebSocket and HTTP tests.
- The literal of `straumr_http::Target` with eight fields is written out about six times in `network/forwarding.rs` and `network/failover.rs`.
- `Socks5Reply::decode(code).unwrap_err()` is how every test makes a refusal. A constructor `Socks5Reply::refusal(code) -> Option<Self>` would say what is meant.
- `verdict::cases` is a fixture used by three modules, and well done. The same could serve `error/tests.rs`, which rebuilds the same errors.

## STR-293 - Smaller observations on the proxy connector

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `connector/dial.rs`: `nonces` is taken from the first permit and passed to every later `Handshake::selected`, also after `destinations.renew` has fetched a new permit, whose entry can be another one if the refusals were cleared meanwhile. It is harmless today, as only SOCKS renews and SOCKS has no nonces. A permit that carries its nonces into the handshake would make it impossible.
- `drive.rs::advance` zeroes a 4 KiB buffer on each poll, also when it only writes. SOCKS and CONNECT replies are small.
- `Search::begin` clones the whole `ProxyConnector` for each attempt: 16 fields, two TLS policies among them. One `Arc<Config>` would do.

## STR-294 - `Handle` is three types in one

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`model::Handle(Vec<u8>, Option<(SessionId, HandleKind)>)` is at once the raw bytes of a decoded
reply (`Handle::raw`, no binding), a bound file handle and a bound directory handle. The
differences are checked at run time in `Handle::check`, called from a `match` in `Session::queue`.

- That `match` ends in `_ => {}`. A new request that carries a handle is sent unchecked until
  someone remembers this place.
- `Expect::Handle` does not say which kind. `Session::accept` recovers it by matching
  `pending.operation` against `Op::Open` and `Op::OpenDir`, with an unreachable third arm that
  reports `Mismatch::Kind`, a server fault, for what would be our own mistake.
- `Error::HandleKind` is public and exists only because the kind is a value.
- Deriving `PartialEq` compares the binding, so equal wire bytes from two sources are unequal.

Proposal: `RawHandle` in `proto` (what `Reply::Handle` holds), and `FileHandle` and `DirHandle`
in `session`, each with a private `SessionId`, mintable only by `Session::accept`. `calls::open`
returns `Call<FileHandle>` and `calls::open_dir` returns `Call<DirHandle>`. `read`, `write` and
`fsync` take the first, `read_dir` the second, and `close` and `fstat` a sealed trait. The wire
codec works on raw bytes. `Error::HandleKind` goes. `Error::ForeignHandle` stays, as one check
at one place. It also removes `model`'s dependency on `session`.

## STR-295 - `Purpose` hides three meanings under `Internal`

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`change::Purpose::Internal` is used for:

- requests on the temporary file of an atomic upload (`Client::ask`, when `self.atomic` is some),
- an open for writing that creates nothing (`open_existing`),
- the close of a file that was only read (`begin_close`).

The common reading is "do not list it", which is the consequence and not the fact. The first case
is also inferred from ambient state: `ask` looks at `self.atomic.is_none()` rather than being told
on whose behalf it works. Say what the entry is (`TemporaryFile`, `OpenedExisting`, `ReadOnlyClose`,
and so on) and let `is_listed` derive the consequence. See CON-166 for the sites this would collapse.

## STR-296 - Boolean triples that can be swapped

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `Login::new(new_keys: bool, marking: bool, reads_config: bool, pid)`. Tests call it as
  `Login::new(true, true, false, 7)` in four files. `login::Plan` already names the three fields,
  and `Plan::bind` then unpacks them into the positional call. Drop `Login::new`, keep
  `Plan::bind`, and give the fields the types they come from: `HostKeyPolicy`, and an enum for
  marking. Inside `Login` the same facts are stored again: `pid: Option<u32>` and
  `LoginMarks::Disabled` both say "not marked", and `Notice::Unasked` says "not `AcceptNew`".
- `transport::close_output(failed, finished, late)` and `process::wait_outcome(enough, late)`. Both
  take facts from two different drivers by position. `close_output` returns `Option<Close>`, of
  which only `Expired` is possible.
- `reads_config` and `isolated` are the same fact with opposite polarity, passed on as a bare
  `bool` through `template`, `authentication`, `CommandTemplate`, `Plan`, `Login` and
  `RejectedOption::applies(!isolated)`. Use one two-valued enum taken from `SshConfigFile`.
- The compaction class in `change::compact` and `Entry::history` is `Option<(bool, usize)>`, where
  `true` means harmless. A small struct `Charge { class, bytes }` would do.

## STR-297 - Public booleans where a sibling is already an enum

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`DownloadOptions` has `Length` and `ChangePolicy`. The upload side has `exclusive: bool`,
`fsync: bool` and `UploadCheckpoint::resume(path, offset, created: bool)`.

- `exclusive` means two different promises. A direct upload gets an exclusive open. An atomic one
  gets a plain rename that some servers will not refuse. The doc comments on
  `UploadOptions::exclusive` and `upload_atomic` need a paragraph each for it. Internally the
  atomic case already has a private enum (`Publish::{Exclusive, Replace}`), and the direct case
  another (`StartUpload`). Make the policy an enum, and consider separate option types for direct
  and atomic uploads so that each says what it can promise.
- `created: bool` is the caller vouching for ownership of a remote file, the one fact here that can
  destroy somebody else's data. `resume(path, 0, true)` reads as nothing. Use an enum such as
  `Provenance::{Unknown, MadeByThisUpload}`.

## STR-298 - Unit types exist and are unwrapped at the first use

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`model` defines `UnixSeconds`, `ByteCount`, `PayloadLimit` and others, but:

- `Attrs::mtime()` returns `Option<u32>`, and so do `Snapshot`, `FileEvidence::Reported`,
  `DownloadCheckpoint::mtime` and `DownloadCheckpoint::resume(path, offset: u64, size: Option<u64>,
  mtime: Option<u32>)`.
- Sizes and offsets are raw `u64` everywhere, so `resume`'s offset and size, `SizeMismatch`'s
  expected and actual, and `WriteProgress`'s three counts are all mutually assignable. An `Offset`
  with checked addition would also absorb `client::advance` and the `u128` in `Reads`.
- `Limits::read` and `Limits::write` are both `PayloadLimit`, the one swap that matters there.
- The macro gives every unit a public field and a `From<raw>`, so `.into()` mints any of them from
  anything.
- `ByteCount` serves only `StatVfs`.

Either carry these through or drop them. Now they are cost without protection.

## STR-299 - Output positions of SFTP are half typed

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`session::OutputPosition(u64)` marks where a request ends in the byte stream. Everything it is
compared with is raw: `Session::sent`, `Session::opening`, `Arrival::sent(end: u64)`,
`WriterPosition::{confirmed, possible}` and the blocking driver's `State::written`. The proof that a
request was, may have been, or was not sent rests on these comparisons, so this is the place in the
crate that most deserves one position type. `Session::was_sent` also does not check
`ticket.session`, while `remove_reply` and `was_refused` do.

## STR-300 - Change numbers of SFTP

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`DroppedChange::id`, `InterruptedUpload::id`, `Entry::id`, `Receipts(u64)`, `Changes::settled` and
the diagnostic field `upload: u64` are one number space. The docs have to say that an upload's
number is its "opening change number". A `ChangeId` says it. Internally, `finish_close(id:
Result<u64>)` and `settle_before(end: Option<u64>)` pass the same number with two further meanings,
"mine" and "stop before this".

## STR-301 - `Failure` flattens the enums it was made from

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`ProcessFailure` keeps exact state: `Observation::{Pending, Exited, Failed}` and
`CaptureState::{Redirected, Reading, Eof, Failed}`. `ProcessFailure::failure` flattens that into
twelve independent fields:

- `exit` and `wait_error` are exclusive but both optional.
- `login_marks`, `login_evidence`, `rejected_option` and the hidden `verdict` exist only together,
  when `ssh` was started here.
- `capture`, `clipped` and `message` describe one stream, and are meaningless for a custom one.
- A failed wait is in `wait_error` and can be in `io` as well.

Proposal: `Failure { session, transport: Option<PipeFailure>, process: Option<ProcessReport> }`
with `ProcessReport { end: Pending | Exited(..) | Unobservable(..), stderr: Capture, ssh:
Option<LoginReport>, cleanup }`, and `Capture` carrying its text where there can be one.
`Capture::None` and the "absent for custom transports" comments then go. `Failure::is_silent` and
the detail logic of its `Display` get simpler too.

## STR-302 - `InterruptedUpload` can contradict itself

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`publication`, `leftover` and `cleanup: Option<Outcome>` are three public fields for one state. The
type allows `cleanup: Some(Done)` with `leftover: Present`. `Client::move_on` computes `leftover`
from the fate of the removal and stores that fate beside it. Make the leftover carry the evidence:
`Leftover::{None, Present { why: NotAsked | Refused(..) }, Unknown}`.

## STR-303 - A session ID inside an I/O cause

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`IoCause(Arc<io::Error>, Option<SessionId>)`. The second field is not about the cause. It is there
because `Error::Spawn`, `Pipes` and `WorkerSpawn` have no session field, and `Error::in_session`
fills it afterwards. `Error::details` reads it back for these three variants only. `in_session` also
returns every other variant unchanged, without a word. `InvalidConfig` has the same late-filled
field. One `Setup { session, kind }` variant, or an outer error struct with an optional session,
would hold it once.

## STR-304 - Local failures of SFTP travel through `io::Error` and are fished out again

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Source` and `Sink` return `io::Error`. So `local::Step` (operation and cause) is boxed into an
`io::Error` by `local::at`, passes through `Client::local` as `Error::Local`, and is recovered by
`downcast_ref` in `Error::with_local_path`. `LocalFault` (not regular, prefix too short, adapter
count) takes the same road and never comes out: a caller who wants to branch on "the local file is
shorter than the checkpoint" has to call `source.get_ref()` and downcast.

Both traits are private. Let them return a typed `LocalFailure { operation, fault }`, convert plain
adapters at the edge, and expose the fault as a field of `Error::Local` and `LocalFile`.

## STR-305 - Outcomes of SFTP that a machine gets only as prose

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `Error::metadata()` is made for logs: a bounded category without private text. It returns
  `impl Display`, and the category is one of 34 string literals. Return a struct with a public
  `ErrorKind`, a session and a status. `client::end_reason`, `Opening::ready` and the `io::ErrorKind`
  conversion would match on that kind too.
- `RejectedOption::required_version()` returns `"8.5"` or `"8.7"`.
- `Limit::RequestTooLong` is returned for a path that is too long, for a handle that leaves no room
  for data, and for a publication rename that would not fit.
- `Limit::Outstanding`, `Cleanup`, `ReplyBytes`, `OpenFiles` and `DirectoryDepth` do not carry
  their limit, while `MaxSize`, `MaxEntries` and `ListingBytes` do.

## STR-306 - SSH settings are validated late and then lose their type

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`SshConfig` keeps `host: String`, `user: Option<String>`, `port: Option<u16>` and
`options: Vec<(String, String)>`, and validates in `template()`. There `Host`, `User`, `Options`
and `Inherited` are good borrowed proof types, but they die with the call.

- An option name has no type. Case-insensitive equality is repeated in `Options::first`, the
  `fixed` check, the `leaks` check and `RejectedOption::hint`, and `IdentityFile` is an exception by
  string comparison inside the `set` closure. `OptionName` with its own `Eq` would hold the rule,
  and a table could say which names are fixed, accumulate, or leak a secret.
- Environment names have the same problem. `Variables::get` compares ignoring ASCII case on
  Windows, and `SshConfig::variables` upper-cases for the same purpose.
- `Auth::Password` needs a user, but the type does not hold one, so `authentication` checks for it
  twice.
- `port(0)` is accepted and refused later. `NonZeroU16` would refuse it at the call.

## STR-307 - `Connection` should own the life of a session

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

The state is now spread over:

- `Session::ended`,
- `Connection::end: Option<End>` with `Waiting` and `Finished`,
- `Connection::told`, `Connection::reported`,
- `Connection::phase: Opening | Running { idle_left }`,
- `Fault::delivery`, which says whether an error returned now is the end,
- `Opening::reason` before the client exists.

All the behaviour, in `client/connection.rs`, is `impl<T: Transport> Client<T>`: `step`,
`end_with`, `fail`, `die`, `ended`, `notice_end`, `poll_words`, `cut_words_short`, `account`,
`report_end`. `Connection` itself has none, and its fields are `pub(super)` so that the parent can
reach in. The driver reaches through it too: `Sftp::messages` reads
`self.client.connection.transport.process`.

Combinations that should not exist can be written down: `end` is `None` with the session ended (a
normal close), `told` without an end, `Waiting` while still usable. `Client::ended` treats every odd
one as `Disconnected`.

Proposed:

```rust
enum Life {
    Opening { until: Deadline, timeout: SessionTimeout },
    Running { idle_left: Duration },
    Dying   { reason: SftpEnd, words_until: Deadline },
    Over    { reason: SftpEnd, error: Option<Error> }, // taken by the call that tells
}
```

One `transition` function reports to the observer, so "once" follows from the shape. The error is
moved out by the call that delivers it, which replaces `told`, and `Fault` becomes
`Result<T, Stopped>` with `Stopped::{Call(Error), End}`.

What makes this look hard is that `die` has to settle the ledger at the same moment. The seam is
narrow: `Connection` needs a callback, or returns the tickets it has judged as unknown or not sent,
and the ledger consumes them. That gives three owners with clear jobs:

- `Connection<T>`: transport, session, deadlines, life. Knows tickets, not changes.
- `Ledger`: `Changes`, `transient`, `dropped_files`, the permit count, `atomic` and `interrupted`.
  Knows changes, not bytes. It could be tested without a transport.
- `Client<T>`: operations written over both.

This is a rewrite of `client.rs` and its children, and I think it is the right one. The children all
start with `use super::*`, so they share one namespace and one struct, and the split into files is
one of length and not of responsibility.

## STR-308 - The atomic upload is a machine without a home

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Atomic` holds the state, `Client::move_on` changes it, `change::Step` tags its requests in the
ledger, `Client::apply` and `Client::die` route fates to it, `conclude_upload` publishes to three
places (`self.interrupted`, `changes.uploads`, the observer), and `remove_temporary` starts the last
step.

Move the transitions into `Atomic::on(&mut self, fate: &Fate) -> Next`, with the phase as the only
position. The phase says which step was asked, so `Purpose::Atomic(step)` needs no step and the
stale-pair problem goes. `Next` is `Continue`, `Remove` or `Concluded(InterruptedUpload)`. The table
"rename refused, then no file to remove, so unknown" becomes a pure function that can be tested for
every pair of phase and fate, without a peer. Today those cases need scripted servers.

`remove_temporary` returns `InternalFault::MissingHandle` ("an opened file has no handle") when the
phase is not `Owned`. That is another invariant under a borrowed name.

`interrupted_upload()` and `take_dropped_changes().uploads` return the same records through two
doors with different rules on when they disappear. One of them can go.

## STR-309 - Process supervision belongs below this crate

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`process.rs` (900 lines) mixes four jobs: observing any child, collecting its stderr, the SSH login
verdict of that stderr, and the vocabulary of driver setup (`PipeStage`, `Stream`). The first is not
about SFTP: `end_of` and `descriptor` (pidfd), `Backoff`, `observe`, `retire`, `WatchFallback`,
`driver/tokio/child.rs` nearly whole, and `ProcessEnd` in `driver/blocking/pipes.rs`. Of the family,
`straumr-diagnostics` already owns the kill and the reaping, and the proxy crate has a third waiting
loop.

- Move observation of a child beside `Reaper`, with a blocking and a Tokio wait behind features.
  The proxy then gets the pidfd wake for free.
- That raises a question about the name. `straumr-diagnostics` would be "events, threads and
  processes". A separate `straumr-process` crate over it is the honest shape.
- `WatchFallback` is a public enum with global counters (`WatchFallback::Denied.count()`), the only
  diagnostic of the crate that is not an `Event`. An operator who listens to the observer never
  hears of it. Make it an event, with a rate limit, or move it with the code it describes.

## STR-310 - Module tree of straumr-sftp

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

The tree is flat and named by history. `client::transfer` holds public option types, `types.rs`
others, and `options.rs` holds `RejectedOption`, which is about `ssh`. `limits.rs` holds protocol
constants, thread buffers, `ssh` prompt lengths and display budgets, and imports from `proto` and
`types`, which import from it. Other cycles: `proto` with `error` and `model`, `model` with
`session` (through `Handle`), `error` with `change` and `local`. Two limits are not in `limits.rs`
at all: 1024 worker threads in `driver/blocking.rs`, and the semaphores of 32 starts and 64 file jobs
in `driver/tokio.rs` and `local/tokio.rs`.

Suggested layers, each depending only on those above it:

```
text                      (or straumr-base)
model/      path, attrs, open options, limits, statvfs
proto/      codec, operations, status, extensions, its own ProtocolError, its constants
session/    ids, tickets, typed handles, calls, send positions, limit negotiation
client/     connection, ledger, atomic, transfer, files, paths, options, errors
transport/  the trait, Source and Sink
process/    child link, stderr capture, launch
ssh/        config, options, resolution, authentication, prompts, login, versions
local/      paths, gates, files
driver/     blocking, tokio
```

- **`error.rs`** (1537 lines) holds settings errors, `ssh` prompt rules, process reports, path
  faults, limits, the client's internal `Fault`, and the umbrella. Each belongs beside what produces
  it. `Error` with 34 variants also serves layers that can produce three: `RemotePath::new` returns
  `InvalidPath`, `Decoder` returns `Protocol`, `Disconnected` or a limit, `SshConfig::validate` only
  `InvalidConfig` (`resolve_program` has to match on it and pass on "any other" that cannot occur).
  Per-layer error types with `From` into `Error` make those signatures true.
- **`ssh.rs`** and `login.rs` are two halves of one contract with OpenSSH. `log_verbose(new_keys)`
  and `Plan` both derive from `Place::selected`, and `SshCommand::launch` has to build them with the
  same arguments. Let `Plan` own the option value: `plan.log_verbose()`.
- **`driver/blocking.rs`** is not thin: shared buffers, three thread loops, admission, write offers,
  setup and the public `Sftp`. The shared `State` with its six flags (`read_ended`, `write_failed`,
  `writer_gone`, `end_is_told`, `stop`, `news`) and `Admission` is a state machine without I/O.
  Tokio's `Writer::{Open, Closing, Finished, Stopped}` is the clearer model of the same thing. Move
  `State`, `Batch` and the hand-over into a module that can be tested without threads.
- **`api.rs`** is right in idea. Still outside the macro, and duplicated with their docs, are
  `messages`, `from_command`, `from_command_with_stderr`, `connect`, `connect_with`,
  `connect_validated`, `download_file`, `upload_file` and `Debug`.

## STR-311 - The public sans-IO core of SFTP is only half of one

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`pub mod session` invites a driver of one's own. But such a driver cannot do what ours do:

- `apply_limits`, `receive_at`, `retract_sent`, `was_sent`, `require_extension` and `end` are
  `pub(crate)`. A foreign driver cannot apply the packet limit that it negotiates, nor say how much
  of its output may have been lost.
- The negotiation of limits is in `Client::handshake`, not in `Session`.
- All that makes the crate valuable (settling dropped calls, checkpoints, atomic publication) is in
  `Client<T: Transport>`, which is private, as is `Transport`.

Either make `Client` and `Transport` the public core and `Session` an internal of it, or complete
`Session` and move negotiation into it. The middle state makes promises that no driver of the crate
relies on.

The facade also exports many things twice: at the root and in `model`, `proto` and `session`. The
unit types, on the other hand, are only in `model`, though root types have them as public fields.

## STR-312 - Tests of straumr-sftp

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `tests/suite` is divided by three different axes: by theme (`hostile`, `clock`, `upload_mode`,
  `changes`), by driver (`on_tokio`) and by peer (`interop`, `openssh`, `process`). `changes` is
  Tokio throughout except for `changes/blocking.rs`, so the tests of the blocking driver's end
  handling compile only with the `tokio` feature. `on_tokio` is gated on Unix as a whole, though
  much of it uses in-memory streams.
- Scenarios are run on both drivers only where somebody wrote both: `upload_mode::expect`,
  `both_drivers_report_session_and_pipe_events`. Findings BUG-128 and BUG-129 sit in that gap. What the
  design has is one client over a `Transport` trait. The matching layout is a contract suite for
  `Transport`, run against both drivers, plus one client suite over a scripted transport. The start
  of the latter exists as `Script` in `client/end_tests.rs`.
- The ledger and the atomic upload have few unit tests of their own, since they cannot be driven
  without a client. STR-307 and STR-308 change that.
- Single `#[test]` functions stand between production items in `client.rs`, `error.rs`, `ssh.rs`,
  `limits.rs`, `model/path.rs`, `client/prepared.rs`, `client/transfer/mod.rs`, `local/gate.rs`.
- `limits.rs` includes `../../../docs/timeouts-and-errors.md` from a unit test in `src`. The file is
  not in the published package, so its unit tests do not compile from there.

## STR-313 - Smaller observations on straumr-sftp

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `Client::before_settling` repeats `Client::local` for `LocalOp::OpenSource`, and `local` maps four
  operations to `LocalWait::BeforeSettlement` that only arrive inside other errors. The mapping and
  one of the two functions can go. `LocalWait` could be the parameter of `local`.
- `FileEvidence::Reported { size, mtime }` and `transfer::Snapshot` are the same pair, filled from
  the same attributes. `file_evidence()` is a side channel that is valid until the next call. It
  would be better as part of the result of a transfer, which is now a bare `u64`.
- `UploadCheckpoint` has two sources for one fact, `created: bool` and the shared `CreationCell`. A
  cell that starts out set would do for a restored one.
- Three enums are called `Phase` (`client`, `client/atomic`, `process`), a fourth is in `login`, two
  `Disposition` (`model`, `process`) and a third in `straumr-diagnostics`, two structs `Prepared`,
  two `Process` and two `Pipes`. `ProcessFailure` is the live state of a process that mostly has not
  failed.
- `Transport::Close` doubles as the result of waiting for a process (`process::wait_outcome`), where
  "closed" is not meant.
- `Shared::guarded` in the blocking driver uses `PipeOp::WriteInput` to mean "this is the writer
  thread". `ThreadRole` exists for that.
- `upload` names `Op::Write` by hand when it builds a refusal, though the ticket carries the
  operation.
- `Error::NotADirectory` prints `create_dir_all {path}`, a method name in an error text.
- The timeouts of this crate cannot be turned off (`SessionTimeout` is at most one day), while
  `set_deadline` takes a `Duration` with `Duration::MAX` as off. Two conventions meet in one
  options type and its session.

## STR-314 - Instants do not say whose clock they are from

*Hunter `foundation`; paths relative to `crates/`.*

`Cutoff` carries its clock and `SystemWake` marks an instant of the system. That is the right
idea, applied halfway. `Deadline` wraps a bare `Instant`, and the ways out are open:
`Cutoff::from_engine(clock, end)`, `Alarm::set(end)`, `Timer::wait(end)`, `Sleeper::sleep(end, ..)`,
`Cutoff::share_at(reading, ..)`. The docs say that they "cannot verify the origin of an instant".
A `Deadline` from `TimedSocket` (always the system's) and one from a paused Tokio clock are
interchangeable to the compiler. `Watch::left` and `Until::end` depend on the caller knowing that
the end is "on the clock of the transport".

A sans-IO engine that is fed one timeline does not need a lifetime or a generic for this. It needs
two types: a `Reading` that only `Clock` can mint (through `straumr_time::now`), with an identity of the
clock's time base, and deadlines derived only from a `Reading`. Then `same_time` is a comparison of
identities, `from_engine` can check in every build, and `project` is the only way across.

## STR-315 - `BlockingClock` proves nothing

*Hunter `foundation`; paths relative to `crates/`.*

`BlockingClock::independent(clock)` is a type for "this clock goes on while my thread blocks". The
constructor accepts any clock and all call sites wrap whatever they were given
(`straumr-server/src/{stop.rs, blocking/listener.rs, blocking/rest.rs, web/drive.rs,
web/outbox.rs, web/park.rs}`, `straumr-sftp/src/driver/blocking.rs`,
`straumr-proxy/src/system/process.rs`). `TokioClock` documents that it is unusable for that from
the thread that runs its runtime, and `Clocks::monotonic` accepts it. The result is a hang.

Let the clock say it. Add a required method on `Clock`, such as `fn progress(&self) -> Progress`
with `Independent` and `NeedsItsRuntime`, and make `BlockingClock::new` fallible, with
`BlockingClock::vouched_for` as the greppable exception. `TokioClock` knows the flavour of its
runtime already (`pausable`).

## STR-316 - Unix time has no type

*Hunter `foundation`; paths relative to `crates/`.*

Wall time is `Option<Duration>` from `WallClock::unix`, `SystemTime` from the server's
`Clocks::time`, `u64` seconds for `HttpDate` and `calendar::LAST_FOUR_DIGIT_SECOND`, `i128` seconds
for `EpochDay::{at, split}` and `ServerIdentityAges`, a struct over seconds in
`straumr-tls/src/x509/time.rs`, and `u64` FILETIME ticks from `calendar::filetime`. The
`Duration` of `WallClock` is the dangerous one: it is the type of every timeout, so a date can be
handed to `Cutoff::after`. `straumr-base::calendar` should own `UnixTime`, and FILETIME should be a
newtype, since both `straumr-proxy/src/auth/ntlm.rs` and `straumr-tls/src/system/windows/decision.rs`
split and saturate it separately.

In the same module `CivilDate::fields() -> (i64, u8, u8)` and `TimeOfDay::fields() -> (u8, u8, u8)`
are tuples of siblings, and `CivilDate::new(year, month, day)` takes two adjacent `u8`. The
constructor catches only the swaps with a day over 12. Named fields and a `Month` would do.

## STR-317 - Bare booleans at the seams of waiting

*Hunter `foundation`; paths relative to `crates/`.*

Each is fine alone. Together they are what makes the blocking stack hard to follow:

- `exchange(error, |last: bool| ..)`: "this is the last look, do not write". Use
  `enum Look { Both, LastReadOnly }`.
- `Watch::wait(..) -> io::Result<bool>` and `sockets::wait(..) -> io::Result<bool>`: true is "may
  be ready", false is "time passed, perhaps not all of it". `Vain::waited(ready: bool, took)` feeds
  on it. Use `enum Woke { MaybeReady, TimePassed }`.
- `complete(.., may_wait: bool)`, `write_by(.., given: bool)`, `Opportunity::at(now, end, bar, may_wait)`
  where `end` and `bar` are two adjacent `Deadline`s of opposite effect. `Until` has both already.
- `(Arc<()>, Way, Own)` appears as an anonymous tuple in `Mark`, `Active` and `Operation`. It is
  "what is left of a call", and wants the name `Continuation`. The `Arc<()>` is a transport's
  identity and wants `TransportId`.
- `HttpRootLoad { queued: bool, retry: bool, failure }` and
  `ProxyLookupFailure::Timeout { caller, shared_out, routes_known }` are three flags a reader has
  to decode from a log line.

## STR-318 - Failures of the foundation that are only prose

*Hunter `foundation`; paths relative to `crates/`.*

- `SystemClock::register` returns `io::Error::other("timer thread unavailable")`,
  `Operation::within` returns `io::Error::other("thread wait scope unavailable")`,
  `TokioClock::register` returns `"Tokio driver unavailable"`. Three permanent conditions of the
  environment that a caller can tell from a transport failure only by comparing text. Worst is
  `within`: its error means that the work was never begun, and `within_io` flattens it into the
  same `io::Result` as the work's own failure.
- `HandoffError<S>` is good. `Prepared::into_inner`, which does the same handoff, returns a bare
  `io::Error` and drops the socket on failure.
- `BadCount` is typed but its `Transfer` carries `SignerInput`, a rule of the TLS signer
  (zero offered must report `None`) in the base crate. `Transfer::check` should be about buffers,
  and the signer's rule should live in `straumr-tls/src/stream/signing.rs`.

## STR-319 - Break the cycle: events, host services, time

*Hunter `foundation`; paths relative to `crates/`.*

Today:

```
base <- diagnostics [events, gather, threads, processes] <- time [clock, waits, sockets, tcp, socks]
```

`process.rs` opens with the reason: "It is here since both crates that start some depend on this
one". `thread.rs`: "Every crate with threads depends on this one, which has the event." Both are
accidents of the graph. They cost:

- the reaper keeps time by hand (`now: fn() -> Instant`, `Policy`, `saturating_duration_since`, a raw
  `wait_timeout`, "real-time" comments), next to a crate that has `Deadline`, `Sleeper` and `Backoff`;
- the timer thread's owner has to depend on the crate with X.509, SFTP and proxy vocabulary to
  start one thread and send three events;
- features named `threads`, `process`, `observer` and `log` on one crate, of which only the last
  two are about diagnostics.

Proposed:

```
base      errors, panics, wakers, foreign code, locks, wiping, base64, calendar, ids, Capacity
events    the sink: observer, logger, gather/carry, Level, a small core vocabulary
host      NamedThread, SystemClock and its keeper, the reaper         (base, events)
time      Timeout, Deadline, Clock, Cutoff, Alarm, Timer, Sleeper     (base)
stream    ask, loss, bounds, exchange, verdicts                       (base, time)
socket    TimedSocket, Prepared, options, keepalive, Unix streams     (stream, host)
```

`time` becomes free of threads: `SystemClock::sleep_until` needs the keeper, so the *trait* stays in
`time` and `SystemClock` moves to `host`. The reaper then uses `Deadline` and `Backoff`. A facade
crate can keep the public names in one place if that is wanted.

## STR-320 - `straumr-diagnostics` is the owner of domain decisions

*Hunter `foundation`; paths relative to `crates/`.*

The crate claims to hold words. Several "words" are the working types of other crates, by
re-export, and carry behaviour that the program branches on:

- `ProxyHelperQuery::exit(code) -> ProxyHelperExit`: the exit codes of `gsettings` and `nmcli`.
  `straumr-proxy/src/system/process.rs`, `posix.rs` and `posix/network_manager.rs` decide the proxy
  settings by it. Parsing the behaviour of a foreign program has no business in an event crate.
- `ServerPhase::waits()`: whether an interruption abandons work. `straumr-server`
  (`web/runtime.rs`, `web/blocking.rs`) decides by it whether a cancelled connection is a failure at
  all. The server's `Phase` *is* this type.
- `SftpPipeOp::is_transport()`: `straumr-sftp/src/error.rs` decides by it whether an error is
  wrapped as final. `SftpTimeout` and `ProcessStopOp` are public parts of sftp's error type.
- `HttpRetirement`, `ServerSecurity`, `ServerStreak`, `DrainReason`, `AdmissionRejection`: the domain
  types of the client pool and the server under another crate's name.

Others are mirrors with a hand-written projection: `TlsFailureLimit` for `TlsLimit`, `HttpLimit`
for `LimitKind`, and the whole of `certificate.rs`, 340 lines, repeated by
`straumr-tls/src/tls/pki/rule.rs`, whose macros exist only to copy names from one enum to its
twin. The matches are exhaustive, so they do not drift silently, except where open crypto errors
fall into `Other`. But each new certificate rule is written three times.

And `subject.rs` is a 280-line match in the bottom crate over the internals of all others, in which
the level and the subject of an event are decided far from its declaration in `event.rs`.
Adding one event to SFTP edits two central files of a crate that TLS and crypto depend on.

The right move is large: **each crate owns its events**. The core has

```rust
pub trait Report: Copy + Debug + 'static {
    const COMPONENT: &'static str;
    fn name(&self) -> &'static str;
    fn level(&self) -> Level;
    fn subject(&self) -> Option<EventSubject>;
    fn judgement(&self) -> Option<JudgementId> { None }
    fn handshake(&self) -> Option<TlsHandshake> { None }
}
```

and an observer gets a `&dyn` view with the common fields and `downcast_ref` to `TlsEvent`,
`HttpEvent`, `ServerEvent` and so on. The TLS event types carry `Fault` and `TlsLimit` themselves,
so the mirrors go. `TlsFailure` moves to `straumr-tls`, on which its users depend anyway. What is lost is one
exhaustive `enum Event`, which is `#[non_exhaustive]`, so that no application can match it
exhaustively now.

If that is too far, the smaller step still pays: level and subject go into the `events!`
declaration beside the variant, and the behaviour listed above moves home, with the enums passed
to the diagnostics as data only.

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`ProxyHelperQuery::exit` in `crates/straumr-diagnostics/src/proxy.rs` decides which exit
code of `nmcli` or `gsettings` means "no settings", and so whether traffic goes direct.
That is discovery policy, in the crate that only reports, and `subject.rs` calls it again
to pick a level. The proxy crate should classify and put the class into the event, which
then derives its level from what it was told.

## STR-321 - `straumr-time` is four crates behind feature flags

*Hunter `foundation`; paths relative to `crates/`.*

`stream`, `socket`, `tcp`, `tokio-socket` are the seams, and `lib.rs` interleaves
`#[cfg]` with a flat list of some sixty exports in which `Step`, `Way`, `Until`, `Watch`, `Cut`,
`Bound`, `Operation`, `Asked` and `Opportunity` stand beside `Clock` and `Deadline`. Particular misplacements:

- **`socks.rs`.** The reply codes of a SOCKS proxy, in the crate for time, behind the feature
  `stream`. Its users are `straumr-proxy` (which decodes them) and `straumr-http` (which holds one in an
  error). It is here because this is the lowest crate both have. So the diagnostics crate, being
  lower still, has to use `u8` (STR-185). With STR-320 done they live in `straumr-proxy`, and `straumr-http`
  takes the typed cause through its own connector error.
- **`tcp.rs` `exhausted` and `no_family`** classify errors of any system call. The proxy asks
  them about `open` and process spawning. They belong beside the error helpers in `straumr-base` or
  `host`.
- **`UnixStream`** for Tokio lives here, while its twin for async-io, `AsyncIoUnixStream`, lives in
  `straumr-http/src/socket/unix.rs`. They share `Look` and the reason. Both belong in the socket crate.
- **`sockets.rs`** is a `#[doc(hidden)] pub mod` that "can change with every release", used by the
  server. That is a crate boundary drawn with a comment.
- **`waits.rs`** has 860 lines and at least five jobs: the busy-loop detector `Vain`, the
  thread-local scopes, the public vocabulary of bounds, `TransportWaits`, and four marker errors
  with their predicates. The files under `waits/` (`plan`, `scope`, `exchange`) are cut well. The
  marker errors belong with `over.rs` as one module `verdict` (BUG-139).
- **`tuning.rs`** gathers constants that are then re-declared as `pub const` in `lib.rs`,
  `sockets.rs`, `loss.rs` and `system.rs`, so each exists twice to have a doc comment. Declare
  each where it is explained.

Four thread-local mechanisms carry the state of a blocking call beside its result: `PUT_OFF`,
`SCOPE`, `SUSPENDED` and `BOUNDS`, with a fifth, `CHECKING`, in the sleeper. They are the price of passing through
foreign `Read` and `Write` implementations, and `context.rs` is right to try to be "one isolation boundary". It
covers two of the four. `foreign` leaves `SUSPENDED` and `BOUNDS` in force on purpose, so a logger or a
clock of the application that itself uses a `TimedSocket` inside of `Operation::within` inherits
the bound of a connection it knows nothing of. I would revisit that: a bound names the transports it is
for only through `Operation::saved`, so tie it to a `TransportId` or drop it in `foreign`.

A longer view: a driver over the family's own streams needs none of them if the blocking streams
had a native trait with `Outcome { Ready(T), Nothing, PutOff, Lost(io::Error) }` and an explicit
`Bounds` argument, with the thread-locals only in the adapter for foreign `Read + Write`. `Asked` is
most of that type already.

## STR-322 - What does not belong in `straumr-base`

*Hunter `foundation`; paths relative to `crates/`.*

Coherent, small modules, well tested. Three remarks:

- `cf.rs`, bindings to Core Foundation, is in the crate that "every crate shares". Its users are the
  macOS parts of the TLS and proxy crates. It is the only reason why this crate would link a framework.
  It wants a `straumr-macos` crate, and there would also be the place to wrap the raw functions
  safely: `Retained<T>` takes any `T`, and nothing ties `T` to the type of the object but the
  caller's `unsafe` claim.
- `SaidByPeer` and `Transfer` are parts of the stream contract, not of a base. They go to `stream`.
- `Lock` and `Ranked` are both public to the family. `straumr-tls` (`tls/keylog.rs`,
  `connector/bridge.rs`) uses the unranked `Lock` outside of tests, so `nothing_locked` cannot see
  those locks. Make `Lock` private to the crate and tests, or have a `unranked!` declaration that states why.

## STR-323 - A missing constructor for an alarm that is off

*Hunter `foundation`; paths relative to `crates/`.*

`Cutoff::after(clock, Duration::MAX).alarm()` is written at seven sites outside the crate to get an
alarm that is not armed (`straumr-http` `gate.rs` and `session.rs`, `straumr-proxy` `logins.rs`,
`straumr-server` `web/runtime.rs`, `straumr-sftp` `driver/tokio.rs`, `straumr-ws` `dial/blocking.rs`
twice) and once in `Timer::new`. The server and sftp have wrapped it. Add `Alarm::off(clock)`, and move the
server's `poll_until(alarm, cx, end)` onto `Alarm`.

`gather(work)` followed by `events.deliver()` is likewise written out in several places, and
`straumr-proxy/src/work.rs` has the name for it, `told_after`. It belongs beside `gather`, since
forgetting the second half loses events silently (`#[must_use]` on `PendingEvents` does not help
once it is in a tuple pattern).

## STR-324 - Tests of the foundation

*Hunter `foundation`; paths relative to `crates/`.*

- `straumr-time/src/socket/traces.rs`, `waits/plan.rs` and the scripted process tests are the
  model: policy as data, no sockets. The other two loops of CON-143 have no such test and are tested through real sockets.
- `Timers` and `Desk` carry `#[cfg(test)]` fields (`thread`, `stop`) and need a
  `static SERVICE` for each test, since `SystemSleep` holds `&'static Timers`. With an
  `Arc<Timers>` and a real `stop`, the tests would need neither, and the process could shut the keeper down.
- `settings_sampling` in `tuning.rs` and `settings_process_docs` in `process.rs` read
  `../../../docs/timeouts-and-errors.md` with `include_str!`. Outside of the repository, as from
  the published package, the unit tests of both crates do not compile. A documentation check belongs in
  `straumr-family-tests`.

## STR-325 - Leaked panic payloads are counted, and nobody hears of it

*Hunter `foundation`; paths relative to `crates/`.*

**`panics::retained_payloads`** counts payloads leaked on purpose. Nothing outside its tests reads it and no
event tells of it, so a leak that repeats is invisible. Report it, or drop the counter.

## STR-326 - The cost of a sleep, and of sleeping without a timer thread

*Hunter `foundation`; paths relative to `crates/`.*

- **Cost of a sleep.** `SystemSleep::poll` takes the lock of the one process-wide timer table twice
  (`start`, then `enter`), and clones and replaces the waker on every poll, also if it
  `will_wake` the same task. `enter` could look at the stored waker first, and `start` could be an
  atomic load in the running state. This is on the path of every connection with an armed alarm.
  I have not measured it.
- **Without a timer thread** each pending sleep blocks its executor's thread for up to a
  millisecond per poll. That is documented. With many connections on one runtime thread these add
  up one after the other, so the fallback degrades with the number of sleeps, not by a fixed amount.

## STR-327 - `OperatorError` should be the type that is recommended for logs

*Hunter `foundation`; paths relative to `crates/`.*

**`WithCauses` prints foreign text unescaped and without a bound**, as documented, and is
re-exported at the root of nearly every crate as the way to log an error. `OperatorError`, which is bounded,
escaped and vouched for, needs a `Recogniser` that is `#[doc(hidden)]`, so an application cannot
build one. I found no use of it outside the base crate. After BUG-141 it needs no recogniser and
should be the type that the docs recommend for logs.

## STR-328 - `HandClock` identifies a wait by how long it has left

*Hunter `test-kit`; paths relative to `crates/`.*

`HandClock::waits(left: Duration)` and `run_out(left, ready)` find "the" wait by an exact remaining
time. The doc states the condition: "That tells which wait it is, if every limit has another
length". Dozens of call sites across http, proxy, server, sftp and ws depend on it, and nothing
checks it. Two drivers that both arm 5 s satisfy each other's condition. `run_out` can then advance
the clock for the wrong wait and count itself as served. Defaults do coincide in this family
(5 s closing, 10 s opening, 60 s idle and keepalive), so changing a default can quietly change which
wait a test is about.

The other observations have the same weakness: `readings()`, `sleeps()` and `made()` are all
`usize`, and `sleep_after(than: usize) -> usize` takes and returns a sleep's number.
`sleep_after(clock.sleeps())` compiles and is wrong. It has to be `made()`.

`armed()` keeps the first 4096 entries and gives no sign that it stopped.

**Shape.**

- `SleepId`, with `clock.mark() -> Mark` and `clock.sleep_after(Mark) -> PendingSleep { id, end, ahead }`.
- `waits` returns the matching sleeps, and a `sole_wait(left)` that fails on two matches replaces
  most uses. Collisions then fail loudly.
- `armed()` returns a type that knows whether it is complete, or panics past the cap.

## STR-329 - `Server`: the counted and the draining server are two types in one

*Hunter `test-kit`; paths relative to `crates/`.*

`server.rs` holds `counted: bool` beside an `Option<usize>` in the thread, and the contracts differ:

- An uncounted server drains and may simply be dropped.
- A counted one must be `finish`ed, or its drop panics ("counted server dropped without finish").
- `serial` and `concurrent` give the handler a `Peer`, whose reads and writes are bounded.
  `counted` gives a raw `TcpStream` without any timeout.

So the family tests, the main user of `counted` through `tests/common::serve`, run handlers with
unbounded `peek`, `read_exact` and `head_so_far` (`dialling.rs`, `errors.rs`). A client that stalls
there is reported as "test server did not finish" and leaves the thread behind. The precise bound
that `Peer` gives is lost.

**Shape.** `Draining` and `Expecting` as two `#[must_use]` types, with only `Expecting::finish`
returning a result. All handlers take `Peer`. The one handler that needs a socket can call
`into_timed`.

A small related smell: the inner "test listener did not drain" and the outer "test server did not
finish" both run for one `patience()` from about the same moment, so which message appears is a race.

## STR-330 - Preconditions on test sockets that are only in prose

*Hunter `test-kit`; paths relative to `crates/`.*

- `full::fill` and `full::arrived` take `&TcpStream` and need it to be **non-blocking**. On a
  blocking one, `peek` or `write` never returns. The time guard inside is asked only between calls,
  so the guard against hanging hangs. A `NonBlocking<'_>` borrow, made by one constructor that sets
  the mode, removes that.
- `Connection { held: bool }` with public fields says whether a refused write proves anything.
  Make it an enum (`Room::UntilRead`, `Room::MayReturn`), or let `held()` return a
  `HeldConnection`, so that only it offers "is still full".
- `Peer`'s doc says two times are kept apart, one for connecting and one for each read or write.
  `accept_within(listener, limit)` uses one `Duration` for both. `Peer::accept` leaves the listener
  blocking, while `accept_within` and `accept_until` leave it non-blocking. The accepting mode
  belongs in a `Listening` type that owns the `TcpListener`. That would also absorb the
  `bind("127.0.0.1:0")` plus `local_addr()` that nearly every socket test spells out, for which the
  server crate already has two helpers (`tests/support/bind.rs::Loopback` and `support::loopback`).

## STR-331 - Names of host programs, tests and cases are strings

*Hunter `test-kit`; paths relative to `crates/`.*

- `Tool` is looked up by `&str`, and an unknown name panics at run time ("undeclared host program").
  The list is closed, so an enum `HostTool` makes that impossible. `HostTool::ALL` with a
  "needed by the gate" property would also replace the second literal list in
  `host_peers_are_installed`.
- `child::enter`, `complete`, `command`, `run` and `observe` each take `(test, case)` as two
  `&str` of the same type. Every test repeats its own path as a literal, and four sites use
  `case = ""`. The protocol does catch a wrong name, since no start record comes, so this is noise
  and not a hole. A `child::Rerun` made by a macro from `module_path!()` and the function name would
  hold test and case and offer `isolated`, `with_env` and `steps`. Forgetting `complete` would then
  be impossible, because the type writes it when the work returns.
- `supervise` has `completes: Option<bool>`, which means three things: no protocol, must complete,
  must not complete. `observe(.., true)` at the call sites says nothing. Use
  `enum Ends { Completes, Dies, NoProtocol }`.
- In `sftp_contract`, `Role` is typed but the rest of the command line is not. `sftp_process.rs`
  pushes life, address and pause in an order that `src/bin/sftp_peer.rs::arguments` parses
  separately, and which roles need a callback is a `matches!` in the peer alone. Put the data into
  the roles (`Heir(Callback)`) and give one `Invocation` type both `to_args` and `parse`.

## STR-332 - Dates of test certificates

*Hunter `test-kit`; paths relative to `crates/`.*

`UnixValidity` is a good type, and it is bypassed: `VALID_FROM`, `VALID_UNTIL`, `EXPIRED`,
`CHECK_AT` and `recent_check()` are bare `u64` seconds. Those are what `straumr-tls` imports and
converts again. `CHECK_AT` and `recent_check` hang on `UnixValidity` as associated items although
they belong to `FIXTURE` and `recent_validity()` respectively. Methods on a value
(`FIXTURE.ordinary_instant()`, `recent.just_issued()`) returning a `UnixSeconds` would tie each
instant to its interval.

## STR-333 - Outcomes of the test kit that exist only as prose

*Hunter `test-kit`; paths relative to `crates/`.*

`Guard`, `Progress`, `watched`, `joined`, `eventually` and `Server` fail by panic text, and their
own tests match on substrings. That suits a test's end. It does not suit composition: three modules
in the kit and one in sftp each have a private `fn failure(..) -> String` that downcasts a panic
(`clock.rs`, `guard.rs`, `thread.rs`, `straumr-sftp/tests/suite/common/peer/tests.rs`).
The clock's `failed: Option<String>` is the same thing as state. A small `enum Hang { Work,
ThreadEnd, Interrupt, Condition }` rendered once would do, with one `panic_text`.

## STR-334 - Give the test kit a directory

*Hunter `test-kit`; paths relative to `crates/`.*

Move the test crates out of `crates/*` to `testing/*`, or `crates/testing/*`. The seam between
published code and test code is the most used distinction in the repository's rules, and it has no
expression in the tree. Path globs would then replace the lists of CON-184, and the package lists in the
sweeps can be derived.

## STR-335 - Split the test kit by subject instead of by what Cargo allows

*Hunter `test-kit`; paths relative to `crates/`.*

Today's split is an effect of one constraint: a crate's unit tests must not link a second build of
that crate. So `test-wait` depends on nothing, `test-support` stands on `straumr-time` and
`straumr-diagnostics`, and `test-tls` on `straumr-tls`. The layering is right. Within it,
`test-support` has become the place for everything else, and `lib.rs` (693 lines) holds host
programs, environment variables, the OpenSSL version rule, skipping, scratch directories, proxy
variables, FIFOs, process descriptors and one SFTP constant.

By level:

- **`test-base`** (now `test-wait`, no workspace dependency). Waiting, guards, threads, children,
  wakes and paused time. Also what is there by accident of history in `test-support` and needs no
  workspace crate: host programs, scratch, environment inputs, skipping, `limits`, `compiler`, hex,
  random streams, dates, allocation counting, `freed`, `ClosedPort`, `Connection`, `head`. Then
  `straumr-base`, `straumr-diagnostics` and `straumr-time` get them too, which today they cannot use.
- **`test-support`** proper. Clocks, `Peer`, `Server`, observed events and thread roles, which need
  `straumr-time` or `straumr-diagnostics`.
- **`test-tls`**. Certificates, and the machine's trust (see below). Also one pair of client and
  server configurations: `family.rs`, `interrupted.rs`, `stuck.rs`, `signals.rs` (three times) and
  `straumr-ws/tests/support/tls.rs` each build one.
- **`test-peers`**, new, above the finished crates. An HTTP origin, a CONNECT and SOCKS proxy (now
  in `straumr-proxy/tests/support`, and a second `tunnel` in the family tests), an SFTP server (now
  in sftp's `common/peer.rs`), and stream adapters.

One path for each item. At present `patience` is both `straumr_test_support::patience` and
`straumr_test_wait::patience`, by hand-kept re-exports that leave out `look_until` and `until`, for
which the kit itself then reaches around the facade.

## STR-336 - Things of the test kit owned by the wrong crate

*Hunter `test-kit`; paths relative to `crates/`.*

- `HEIR_PAUSE` is part of the contract between `sftp_peer` and `sftp_process.rs`, but lives in
  `test-support`, because `straumr-sftp/src/limits.rs` compares it with its private
  `REAP_BACKOFF_MAX`. Export the bound from `straumr-sftp` behind its test surface, or move the peer
  beside the crate whose behaviour it tests. Only `sftp_process.rs` needs it.
- `machine.rs` and `pem.rs` reach upwards by path into `straumr-tls/testdata` and
  `straumr-crypto/testdata`, which are crates that depend on them. The macro `test_trust!` names
  `::straumr_tls` in a crate that does not know it. Shared fixtures should sit in the kit, and
  `test_trust` in `test-tls` as a function. `on_test_machine(name, ..)` together with an
  `assert!(is_test_machine())` at the use is a capability: let it hand a `TestMachine` to the
  closure, and let `system_trust` need one.

`limbo_json`, `survey_hosts` and `survey_groups` serve `straumr-tls` alone. The WebSocket suite
keeps its variables in its own `test_env.rs`, with a better `Setting` type. Take that type into the
kit and leave each variable with its suite.

## STR-337 - `HandClock` should be a product

*Hunter `test-kit`; paths relative to `crates/`.*

Every public configuration here takes a `Clock`, so users of the crates need a clock that is moved
by hand as much as we do. Meanwhile `straumr-time` cannot use the kit's, since that depends on it,
and has five or six small ones (`Leaping`, `Manual`, `Slow` in `clock.rs`, a `Hand` each in
`sleeper.rs` and `timer.rs`).

Put it into `straumr-time` behind a `test-clock` feature. The tests of `straumr-time`, of all crates
and of applications then share one, and the documentation example `Stopped` becomes a use of it.
Certificate dates should be passed in rather than known to it. While moving it, separate three
things that are now one struct with flags: the hand, the policy for readings and sleeps (`step`,
`leaps`, `asked`), and the `run_out` mover threads.

About twenty `// own clock:` implementations remain in the tests. Many are "time moves when a sleep
is made", "at its first poll", "never", or "on the nth reading". A small policy enum
(`OnSleep::{Wait, LeapAtArm, LeapAtPoll, Never}`) would take most of them. `leaping()` has a trap
worth fixing on the way: it passes time without waking other sleeps that have become due.

## STR-338 - `straumr-family-tests` is four things

*Hunter `test-kit`; paths relative to `crates/`.*

1. Contracts between crates, its real purpose: `dialling`, `errors`, `entropy`, `interrupted`,
   `websocket_handoff`, `late_answers`, `stuck*`, `family`.
2. Tests of one crate that sit here for a technical reason: `sftp_process` ("a published crate could
   not carry" the peer binary), `close_timeout` (only `straumr-ws`), `wiped_credentials` (only
   `straumr-http`).
3. Documentation checks: `settings`, `proxy_variables`.
4. Source-text checks: `diagnostic_names`.

Group 2 goes to its crate, whose `tests` need not be published. Group 3 goes to the owners of the
constants (CON-183). Group 4 should cease to exist (CON-190). What remains can be one binary with modules and
`isolated` where needed. `tests/common/mod.rs` can then go: `dialling.rs` already has to excuse its
unused half, and its contents belong to `test-peers`.

In group 1 the matrix "every connector" is written three times: `ways` in `dialling.rs`,
`direct`/`unproxied`/`through` in `errors.rs`, `client_config` in `family.rs`. That is a domain
list. A new kind of connector or proxy scheme would be added to one and missed in the others. SOCKS
is in the first and absent from `errors.rs`, so "one event has one name whichever connector it comes
through" is not shown for SOCKS. Define `Route::ALL` once.

## STR-339 - Four guards with overlapping duty

*Hunter `test-kit`; paths relative to `crates/`.*

`Guard`/`guarded` (interrupt, then abort), `Progress` (abort on a stalled phase), `watched` (on
another thread, leaves it behind) and `eventually` all answer "this takes too long". They differ in
what may be borrowed and what is left behind, which is a legitimate choice, but the choice is spread
over five module comments. `Guard` and `Progress` have separate watchdog threads and separate ends:
`Guard` panics first and aborts later, `Progress` aborts at once.

One `Watchdog` with `on_late(Interrupt | Abort)` and optional phases would hold both.
`stuck.rs` defines local `guarded` and `arrived` that shadow the kit's names with other signatures.
Rename them.

## STR-340 - `signals.rs` declares system calls by hand

*Hunter `test-kit`; paths relative to `crates/`.*

**`signals.rs`** declares `signal`, `pthread_self` and `pthread_kill` by hand with a literal signal
number and `c_ulong` for the thread, and limits itself to two architectures for that. The workspace
has `libc` as a dependency already, which would remove the guess about the types.

## STR-341 - Every user of the test kit runs `rustc` for one test

*Hunter `test-kit`; paths relative to `crates/`.*

**`compiler::check_sandy_bridge`** and `build.rs` run `rustc` when *any* user of `test-support` is
built, for one test of `straumr-crypto`. They belong there, or in a crate of their own.

## STR-342 - `observer` as a default feature forces a second name on the test kit

*Hunter `test-kit`; paths relative to `crates/`.*

**`observer` as a default feature** forces the workspace alias
`straumr-test-support-unobserved` and an `extern crate .. as ..` in each root of the bench. With
the observing part in a crate or module of its own, off by default, the alias goes.

## STR-343 - The input of a fuzz target: layouts by byte offset

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

The same fact, "byte 13 modulo 6 chooses the gap", is written once in a decoder and once more as a
number in every seed that uses it.

| Where | Decoder | Seeds |
|---|---|---|
| `server.rs` | `self.0[13] % 6`, `self.0[1] % 3`, `self.0[1] / 3`, `self.0[2] % 8`, `self.0[2] / 8` | `(1, 2 + 3 * 0b11_1111)`, `(2, 8 * 4)`, `(14, 0)` in `h1.rs`, `h2.rs`, `talk.rs` |
| `forms.rs` | `Setup::small(at, scale)`, `cuts`, `short` | `&[(0, 4), (6, 27)]` |
| `fuzz-ws` `line.rs` | `Faults::read`, ten fields in order | `[3, 7, 0, 0, 5, 20, 0, 0, 0, 0]` in three files |
| `http1.rs`, `heads.rs` | `setup.map(usize::from)`, positional | escaped bytes |
| `challenge.rs` | `byte >> 3 & 3`, `byte >> 5 & 3` | `b"\xa7Basic..."` |
| `pool.rs`, `tls_tunnel.rs`, `tls_signer.rs` | flags and moduli | local constants, partly named |

Consequences:

- `line.rs::FAULTS = 10` is a hand count of what `Faults::read` consumes. Two targets pack unrelated
  settings into one byte so tightly that `server.rs` has to say "Not every pattern of the highest three
  can be had".
- The scale of time differs without a name: `Input::time` is 10 ms per unit, `Setup::rough` 4 ms,
  `Setup::time` 125 ms and then 5 s.
- `openings.rs::answered`, `losses.rs::seed` and `pump.rs::seed` each write the same `Faults` + answers +
  `Parts` format by hand.

`tls_stream/script.rs::encoding` is halfway there: canonical tags and a test. Its reader and its
constants are still two things.

Proposal: a small codec in the harness, where one declaration gives both directions:

```rust
trait Script: Sized { fn read(from: &mut Bytes) -> Self; fn write(&self, to: &mut Vec<u8>); }
```

Seeds become values (`Faults { breaks: Some(..), ..Faults::none() }.write()`), a test holds
`read(write(x)) == x` for every seed, and mutators can work on values. Existing corpora are local and may
be thrown away. The few regressions have to be converted by hand once.

## STR-344 - How a stream answers: a `u8` whose table is private to the engine and copied outside

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`Wire::answer` in `wire.rs` decides 0..=19 is yielded, 20..=39 put off, 40..=59 interrupted, 60..=159
short, and the rest whole. Two callers know this table and rewrite the bytes:

- `line.rs::Faults::wire`: `if *byte < 20 { *byte += 20 }`
- `pool.rs::pool`: the same loop, for the same reason

If someone rebalances the table, both go on compiling and quietly stop doing what they are for. Then
targets that must not see a yield get one, and report false hangs. Every `HOLDS`, `ANSWERS` and
`ALL_KINDS` constant in the seeds depends on the table as well.

Proposal: `Wire::new(Answers)`, with `Answers::from_bytes(&[u8])` in the engine, a method
`without_yields()`, and authored seeds that say `Held::PutOff` and not `25`. The enum `Cue` exists
already. The cyclic form should use it too.

## STR-345 - How a fuzz run ended

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

There are three vocabularies for one thing, all strings or stand-ins:

- `End` (enum) and `Failure` (enum) inside the engine;
- `"passed" | "expired" | "failed" | "seeds" | "error"`, as `&str` into `cli::terminal`, chosen in
  `cli::finish` **and** in `watchdog::timeout`;
- `"passed" | "failed" | "no result"` in the runner, spelt in `fuzz`, `entries`, `reuse`, `batch` and
  `main`.

`io::ErrorKind::InvalidData` carries "a seed is wrong" from `run.rs` to `cli.rs` (BUG-156). `replay` and
`minimise` flatten a typed `Failed` into `io::Error::other(format!(..))`, so neither can say to a
machine caller that a corpus file now fails, which is a finding and not an error.

Proposal: `enum Outcome { Passed, Expired, Failed(Reproducer), Seeds(..), Harness(io::Error) }`, one
function that prints it, one function that gives the exit code, for all three commands. In Python, a
`StrEnum` for result and for `uncommitted` (`yes`/`no`/`unknown`), and a dataclass for a row of the log.

## STR-346 - The checkpoint: a file format with sentinels

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`watchdog.rs` keeps the state of the worker in one `u64`: 0 is idle, `u64::MAX` is finished, anything
else is a running input. The frame behind it (seed flag, length, name, NUL, bytes) is written in
`Watch::input` and parsed in `timeout`. Make it `enum Checkpoint { Idle, Running { seq, seed, target,
input }, Finished }` with one `write` and one `read`. Then the missing arm of `monitor` in BUG-152 is visible.

## STR-347 - Which end is which in the TLS fuzz targets, as four different things

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

In the TLS targets the role is:

- `client: bool` in `Engine`, `Listener`, `Heard`, `Parties::of`, `finished12`, `RecordKey::tls12`,
  `Talk::{key, finished, largest}`, and in `said: Vec<(bool, Vec<u8>)>`;
- `serves: bool`, the **opposite** polarity, in `tls_signer.rs` and `tls_tunnel.rs`;
- `server: bool` in `tls_wire::verify_content`, opposite again and next to `client: bool` siblings;
- `enum Endpoint { Client, Server }` in `tls_stream/script.rs`.

So the code has `verify_content(!client, ..)` in `prove` and `verify_content(self.engine.client, ..)` in
`is_signed_by`. Both are right, and both must be worked out by the reader. `Keys::P256.parties().of(!serves)`
is another. In an oracle for authentication a swapped role is the worst mistake to make easy.

The version has the same problem: `tls13: bool` in `tls_wire`, `tls_tunnel` and `Engine`, but
`ProtocolVersion` in `tls_stream` and `Setup`.

Proposal: `enum Role { Client, Server }` with `peer()`, and `ProtocolVersion` throughout.

## STR-348 - Raw wire numbers that share a type

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

Fuzzers must be able to send any number, so a closed enum is wrong. Newtypes are not. In `tls_wire.rs`
the content type and the handshake type are both `u8`, and their values collide:

- `CHANGE_CIPHER_SPEC = 20` and `kind::FINISHED = 20`
- `HANDSHAKE = 22` and `kind::CERTIFICATE_STATUS = 22`

`wire::message(kind, body)` and `wire::plain(content, version, body)` take the first argument alike.
Transcripts are `(u8, Vec<u8>)` with a content type in front. Use `ContentType(u8)`, `MessageKind(u8)`,
`Extension(u16)` and `Scheme([u8; 2])`.

`Item.level: Option<Option<Level>>` belongs here too. The outer `None` means "whatever is due", the inner
one "a key that nobody has". That is `enum Protection { Due, At(Level), Foreign }`.

## STR-349 - Three units in one record (fuzz-ws)

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`line.rs`, `losses.rs`, `openings.rs` and `pump.rs` reason with call numbers (`usize`), byte counts
(`usize`) and milliseconds (`u64`):

- `read_by(calls, last) -> usize` takes a call and gives bytes; `read_of(calls, n) -> Option<usize>`
  takes bytes and gives a call;
- `Heard { before, before_calls, after, calls, ended: (usize, usize), at, .. }`;
- `Did { from, to, start, end, flushed }`, two calls, two times and one byte count.

These oracles are the subtlest code in the scope and are the hardest to review for exactly this reason.
Newtypes `CallNo`, `Bytes` and `Millis` would let the compiler check most of it. Milliseconds in `u64`
also exist only here: the wire below takes `Duration`, so every boundary converts. `SECOND` is a `u64` in
`openings.rs` and a `Duration` in `server.rs`.

## STR-350 - Marks of a fuzz target are strings

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

A mark is a `&'static str` that has to be spelt the same in the target, in `Seed::reaches`, in
`milestones.txt`, and for DER readers in `readers.rs`. A typo is caught when the seeds run, or as
`Failure::Unstated` in a fuzz run. An enum per target, declared in `Target`, moves that to the compiler,
and `readers.rs` could then name `keys::Mark::Pkcs1`. The stated purpose of `milestones.txt`, that
deleting a witness together with its mark must be noticed, is a fair one. It survives as a generated and
compared list. It need not be the place where names are defined.

## STR-351 - Two fuzz packages, split by history

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`fuzz/src/main.rs` says that `fuzz` has everything but `straumr-ws`, "which has its own package". It does
not hold:

- `http_pump` and `http_pool` in `fuzz-ws` test `straumr-http` and nothing of WebSocket;
- `bodies`, the other target for the same client, is in `fuzz`;
- the reason is `line.rs`: `Virtual`, `drive`, `Faults`, `Parts` and the call record live in `fuzz-ws`,
  and the pump needs them.

Meanwhile the three targets of one client find a hang in three ways, and `bodies` built its own clock and
idle detector.

Each package also has three names: `ws` for the runner, `fuzz-ws` as a directory, `straumr-ws-fuzz` for
Cargo. The `.cargo/config.toml` files are copies, as are the `brokkr.toml` files, and every list of
packages in the root `brokkr.toml` names both.

I would merge them into one package with modules by crate under test: `crypto/`, `tls/`, `http_core/`,
`http/`, `server/`, `proxy/`, `ws/`. What the split buys is a smaller instrumented build for WebSocket
runs and a finer source set for the reuse of logged passes. If the latter matters, the runner should
derive the sources per **target** and not per package. That would be a better rule than today's, where a
change to the server already invalidates the passes of every X.509 target.

## STR-352 - The references belong beside the tests, as HTTP/1.1 already shows

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`straumr-test-http1::reference` is used by the fuzzers **and** by property tests, conformance tests and
smuggling tests of `straumr-http-core`. Every other second reading is private to a binary crate:

| Oracle | Where it is | Who else could use it |
|---|---|---|
| RFC 5280 path judgement | `path/reference.rs` | tests of `straumr-tls` |
| TLS records, key schedule, hello parser | `tls_wire.rs` | tests of `straumr-tls` |
| HTTP/2 frames, client and server observers | `server/h2.rs` | `straumr-http`, `straumr-server`, `straumr-bench` |
| DEFLATE and zstd readers | `bodies/{inflate,zstd}.rs` | `straumr-http`, `straumr-server` |
| Multipart reader | `forms.rs::plain` | `straumr-server` |
| Challenges and the login policy | `challenge.rs` | `straumr-proxy` |
| Dates | `date.rs` | `straumr-http-core` |

A reference that only runs in the seeds and in timed runs earns much less than it could. Move them to
unpublished crates in the pattern that exists: `straumr-test-http2`, `straumr-test-tls-wire`,
`straumr-test-pki`, `straumr-test-codings`. The targets shrink to a decoder, a run and a comparison. It
also makes the independence of an oracle visible as a dependency edge.

That independence is not complete today, and not always disclosed:

- **`forms.rs`** takes `is_token` from `straumr_http_core::grammar`, the very function that
  `web/multipart.rs` uses. A wrong `is_token` is invisible. `challenge.rs` wrote its own `in_token`; use
  that.
- **`server/h2.rs`** decodes both directions with `straumr_http_core`'s HPACK `Decoder`, and `talk.rs`
  encodes with its `Encoder`. The module comment claims readers "that know nothing of the state of the
  server", which is true of the state and not of the codec. The `hpack` target checks only that a list
  stays within its budget. So within the fuzzers HPACK and its Huffman code have **no** independent
  second reading at all. A small table-and-integer decoder from RFC 7541 would close the most obvious
  oracle gap in the scope, and would give `hpack` a differential property.
- **`server/h1.rs`** reads the server's answers with `straumr_http_core::ClientConn`, so a framing mistake
  shared by both halves of that crate cancels out. `response_verdict` in the reference covers heads only.

## STR-353 - The engine crate holds a transport, and depends on the code under test for it

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`fuzz-engine/src/wire.rs` is by far the largest file of the engine, and no other module of the engine uses it.
It is why the engine depends on `straumr-time` (`come_again`, `say_loss`), which is itself code that the
targets test. Take it out, into `straumr-test-wire`, with the rest of the simulation that every target
now builds for itself:

- **Clocks.** `Still` in `bodies.rs`, another `Still` in `tls_signer.rs`, `Virtual` in `line.rs`,
  `Counting` in `pump.rs`, and `HandClock` from `straumr-test-support` in `server.rs` and `forms.rs`.
  `HandClock::slip` moves the time **without** waking anybody and `Virtual::slip` moves it **and** wakes.
  Same name, opposite contract. `HandClock` with a parking mode could be the only one.
- **Executors.** `server.rs::run`, `forms.rs::arrive`, `tls_tunnel.rs::finish`,
  `tls_stream/asynchronous.rs::Tasks`, `line.rs::drive`, and the parked runtime of `bodies.rs`. Wake flags
  exist four times (`Woken` twice, `Flag` twice), and `forms.rs` imports the one of `server.rs`.
- **Trait adapters.** Around ten `AsyncRead`/`AsyncWrite`/`Read`/`Write` wrappers over `Wire`. The bodies
  are harmless duplicates. The bookkeeping in them, whose waker is kept and what clears it, is a decision,
  and only `tls_stream` says what it is ("Keeps the last waker of each direction").

The crates' own tests hand-write scripted pipes many times over as well, in `straumr-ws`, `straumr-http`,
`straumr-tls`, `straumr-server`, `straumr-proxy` and `straumr-time`. A shared `Wire` would be of use there.

After that the engine is what its first paragraph says it is: mutate, run, count, keep.

## STR-354 - Files of the fuzzers that do several jobs

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- `server.rs` with `talk.rs`: a settings codec, a scripted transport, an application, an executor, and the
  checks. The application and the executor are the parts worth reading on their own.
- `tls_handshake.rs`, over 2000 lines: recorder, live peer, listener, judge, cut comparison, mutator and
  300 lines of seeds. `Conversation` has some thirty fields, half for the peer it plays and half for what
  it knows of the subject. Splitting it into `Peer` and `Ledger` is the seam. `contents` near the end is a
  second `Listener`, with its own handling of key changes, kept only because `Listener` asserts as it reads.
- `pq.rs`: three ML-DSA targets, two targets for a hybrid key share, a DRBG, and a second TLS peer
  setup beside `tls_peers.rs`. `mutate_share` finds lengths by hand (`wire[43]`, `at - 4`, `1665`) in the
  same package that has `tls_wire::extensions_at` and `end_with`. The two share targets belong with the
  handshakes. They also check nothing but the absence of a panic.
- `pump.rs`: the model in `expected` and the after-the-fact check in `has_a_reason` are two oracles for one
  question, one for exact time and one for loose. That is defensible, but they are interleaved through
  `Case`. Two types would show which rules hold where.

## STR-355 - Readers without a fuzz target, SFTP among them, and an inventory that covers two crates

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`readers.rs` is a good idea: no public DER reader without a target. But it finds functions by reading
source lines as rustfmt lays them out, covers `straumr-crypto` and `straumr-tls` only, goes by name
patterns, and cannot tell two types with one name apart (`PublicKey`, `PrivateKey`).

The same question for the rest of the tree has no answer, and there are gaps that show on inspection.
Neither package depends on `straumr-sftp`, so **what an SFTP server sends is not fuzzed**, although it is a
sans-IO reader of foreign bytes and `main.rs` claims to cover "what takes bytes from the network". I also
found no target for PAC scripts, for the server's form and query parameters, `Forwarded`, media types or
ranges, or for `EntityTag`. (Whether those deserve a target is a judgement. That nobody has to make it is
the finding.)

Extend the inventory to every published crate, built on rustdoc's JSON or on an explicit marker in the
source, with an entry `NotFuzzed("why")` as a third kind of evidence.

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- **No fuzz target covers SFTP.** `devtools/fuzz` does not depend on the crate. Three parsers here
  take hostile bytes: `proto::Decoder` with `Session::receive`, `Login::read` and the payload
  decoders. The first and last have good property tests. `Login::read` has only examples, and it
  decides between `HostKey`, `Authentication` and `Connect` from a stream in which the server's text
  and other processes' text are mixed. The property worth stating: without a line that carries the
  bound process ID, no input yields a verdict, however it is cut. The part that needs most
  care is `too_many_attempts`, where an unmarked line is half of a verdict and only the line behind it
  has the mark. (`is_cut_success` also believes an unmarked line, but can only suppress a verdict.)

## STR-356 - The fuzz runner

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

It is careful code, and most of it exists to decide whether an old pass still counts. Two remarks:

- The log of passes is a Markdown table that is parsed, validated and appended to by the program. It is a
  database. Keep it as JSON lines and render the table.
- The engine is already the process supervisor. The runner parses its stdout for one tagged line. If the
  engine wrote the record itself, as a file given on the command line, there would be no protocol to test
  from both sides (`test_protocol.py`, and the re-entrant `runner_protocol` test in `cli.rs`), and BUG-152 would
  not have become "missing record".

## STR-357 - Only one CPU path is fuzzed

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

**Only one CPU path is fuzzed.** Fast paths are chosen at run time, so a run exercises those of the host.
The mask `STRAUMR_TEST_CPU` applies, by the comment in `straumr-crypto/src/bench.rs`, to benchmark builds
and tests only. Enabling it for fuzz builds would let the portable paths of AEAD, hashes and big
numbers be reached by the TLS and key targets.

## STR-358 - Coverage of the fuzzers counts the oracles

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- **Coverage counts the oracles.** Every crate in the build is instrumented, the references, the
  engine and third-party decoders among them, so "N of M edges" does not say much about the crate under
  test, and the corpus also grows by the edges of an oracle. A filter by crate (a rustc wrapper that leaves
  the flags off for others) would sharpen both.
- `run.rs` picks "the newer half" of the corpus with preference but gives no weight to rare edges, size or
  time. Fine for its size. Worth knowing before anyone concludes that a target has run dry.

## STR-359 - Fuzz targets for HTTP that judge or tell too little

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- `http2.rs::h2_client` and `h2_server` check almost nothing beyond the absence of a panic. The much
  stronger observers of `server/h2.rs` exist in the same package and could judge them.
- In `bodies.rs`, `Verdict::Disputed` has a mark ("not compared"), so a run says how often it happened.
  `Verdict::Unknown`, which waives even more, only prints a line.

## STR-360 - A report value has no type and no unit

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`Report::put(&str, impl Display)` takes text and guesses. The consequences are visible all over:

- workarounds for the guess: `digest_prefix` is `x` plus hex "so the record keeps it as text", `scheme` is `x0403` *and* uses `text()`,
  `protocol` is sometimes `text()` and sometimes `put()`; BUG-168 is one nobody noticed;
- precision and scaling are written out by hand at every call: `format!("{:.3}", secs * 1e6 / n)` occurs in some twenty places,
  with 0 to 6 decimals;
- the unit is only a suffix in the key. `server/load/stats.rs::us(f64)` formats any float with three decimals, and is used for
  `client_cpu_ms`, `requests_per_s` and `held_kib_per_body`. Nothing would object to a wrong suffix;
- rates have five spellings: `mib_per_s`, `mb_per_s`, `gib_per_s`, `decoded_mib_per_s`, `payload_mb_per_s`, two of them decimal;
- the same quantity has several names: `rss_open_kib`, `start_rss_kib`, `resident_baseline_kib`; `connections_dialed`, `window_dials`;
  `p50_us` in `http_client`, `latency_p50_us` in `server`, `round_p50_us` in `ws`;
- `observation_s` is the *asked* number of seconds in `http-idle`, `server-idle` and `ws-blocking-idle`, but the *measured* length in
  `sftp-idle`. The three scripts that compare it with the parameter therefore compare the parameter with itself.

Wanted: sealed value types (`Count`, `Bytes`, `Kib`, `Micros`, `PerSecond`, `Ratio`, `Label`, `Choice`) with one renderer each. Key
suffix, tag and decimals follow from the type. `put(key, "literal")` for a number should not compile.

## STR-361 - What was asked for, what was observed and what was derived look the same

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Most scripts end with "the child ran N, not M". In most instruments N is the argument printed back:

- the clearest case is `server/load/cancel.rs`: `for field in ["connections", "completed", "cancelled", "retired"] { report.put(field, count) }`.
  `server-cancel.lua` then checks all four against `count`. The Lua test is called "requires every cancellation and retirement". No failure of
  the instrument to count could ever show there. (The instrument does check each cycle. The four fields are no evidence of that.)
- likewise `count` in `mlkem`, `key-agreement`, `p256-arithmetic`, `signature`, `ct-eq` and all of `pki`; `bytes`/`updates` in `digest`;
  `bytes`/`sends` in `tls-bulk`; `requests` in `http-send`, `http-reply`, `http-compress`, `http-decode`, `http-fields`, `http-stale`,
  `proxy-http`; `blocks` in `hpack-decode`; `handshakes` in `ws-handshake` and `tls-handshake`.
- really counted: `http-callers`, `http-burst`, `http-cancel`, `http-connect` (`latencies.len()`), `tls-connect`, the server's
  `answered`, everything prefixed `peer_` and `server_`.

A reader of a record cannot tell which is which, and scripts spend about a third of their lines on the echo. Make provenance part
of the record: `report.asked(&plan)` writes the whole typed plan once, `observed(..)` and `derived(..)` the others. The echo check then is one
generic function in `result.lua`, and what remains in a script are real checks.

## STR-362 - Failures of the benches are strings

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`common.rs`: `pub type Failure = String; pub type Outcome = Result<(), Failure>`. The class of failure is known only as a side effect
(`Args::usage`), which is lost with the wrong `Args` (BUG-164) or by forgetting it (BUG-165). A caller that wants to branch gets 0, 1, 2 and prose.
At least these are different for whoever runs a comparison:

| Class | Examples now in prose |
|---|---|
| usage | see BUG-165 |
| not possible on this host | not Linux, no user namespaces, too few cores (`pin.rs`), too few descriptors or ports (`ws/idle.rs`), no `sftp-server` |
| wrong build | without `straumr_bench`, without `pac`, `needs_observer`, `check_observer`, another root bundle (`roots-load`) |
| fixture | manifest and file disagree |
| peer | did not start, ended early, silent |
| the crate did something else than expected | all "negotiated ...", "N requests were retried" |
| the measurement is void | observation too long, setup overlaps the first ping, CPU mask or thread names not as expected |

The second, third and last are no regression of the revision under test; the sixth may well be one. An enum with these variants, an exit
code each and a `failure=` line in the frame would let `result.lua`, or a bisect, skip instead of condemn.

## STR-363 - Protocol, TLS and other switches of the benches as `bool` and string

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- `h2: bool` in `server/load.rs::Common`, `server/load/wire.rs::Target`, `Conn::new(io, h2)`, `alpn(h2)`, `server/idle.rs::Plan`,
  `server/idle/peer.rs::Connection::open(address, h2)`, `http_client.rs::Wire { h2, tls }`, `http_client/peer.rs::Script`, while
  `http.rs` has a proper `enum Wire { H1, H2 }`. Each has its own mapping to `"h1"`/`"h2"`; ALPN identifiers come from
  `straumr_tls::ALPN_*` in one place and from literals in `wire.rs`.
- `--protocol` means an HTTP version in four families and a TLS version in `tls-idle`. `protocol` in a `tls-bulk` record is `TLSv1_3`,
  a `Debug` spelling that `tls-bulk.lua` and `tls-negotiation.lua` compare against.
- `Shape { sized, close, wanted_sized: bool }`, `Work { down, peer }`, `Run::one_end(.., client: bool)`, `Setup { client, blocks }`.
- `tls_stream/connect.rs::all(.., window: impl FnMut(bool))`: `true` opens the window and `false` closes it.

## STR-364 - A route of the proxy peer is a number, a string and a key

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`proxy/peer.rs` has `ROUTES: [&str; 5]`, `const DIRECT: usize = 0 ...` as indices into it, a separate list `SCALARS` with the same names
again (plain and with `warm_`), and `Reading::get(&str)`. `proxy/http.rs` and `down.rs`, `open.rs` and `tunnel.rs` pass `"connect"` and
`"direct"` as text. The six `u16` of `Ports` can be swapped freely, and `PORTS` lists them once more in the same order as an array.
Wanted: `enum Route`, `PerRoute<u64>`, `struct ProxyPort(u16)` and `OriginPort(u16)`.

## STR-365 - Counters become strings between two halves of one program

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`http_client/stats.rs` generates a typed `Counts` by macro, prints it, parses it back into `BTreeMap<String, u64>`, and all readers ask
`span.get("updates_stream")`, which panics on a typo. `Span::ENDPOINTS` lists as strings which counters are no differences and is kept apart from
the macro that defines them. The same binary is on both ends, and `serde_json` is a dependency already. Related positional tuples: `ws/wire.rs::Counts::now() -> [u64; 3]`,
`ws/rest.rs::Sums = [u64; 6]`, `server/idle.rs` `(usize, usize)` for entered and left, `Cell<(u64, u64)>` for handled and layers or
evictions in `reply.rs` and `connect.rs`, `chain_files(.., counts: [u32; 3])` in `fixtures.rs`.

## STR-366 - The phase machine is checked at run time only

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`Phases` panics if the calls come in the wrong order, and its comment says callbacks forced that. The callers then build their own
machines around it: `pki/web.rs::State { Ready, Running, Closed }` in a mutex, `ws/messages.rs::Window`, `serving.rs::Plan { opens, closes }`.
`Setup`, `Open` and `Closed` as separate values (consumed on transition; a callback holds `Option<Setup>`) make "finished without a window"
unrepresentable, and `Closed` would carry the duration, so that a derived rate cannot be taken from another clock.

## STR-367 - The size limit of a fixture is decided by its file name

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`common.rs::read_fixture` matches `manifest.json`, `crl.der | crls.der`, `roads.json` and everything else. The caller knows what it reads. A
`Fixture<Kind>` with the limit in the kind also gives the Rust side the thing TOML has: which files belong together.

## STR-368 - Arguments to a bench peer

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`Shape::to_args`/`parse`, `ws Plan::args`/`parse`, `Quiet`, `ws/handshake.rs Plan`, `Script::from_args` (some twenty options with silent
defaults) and the `SHARED` list of `tls_stream/idle.rs` are each a serializer written by hand. `ws/messages.rs` even fills its report by
walking its own argv: `for [name, value] in plan.args().as_chunks::<2>()`. One serde struct per peer, sent as the first line on stdin,
removes BUG-169 and the round-trip tests.

## STR-369 - One registry of benches, everything else projected from it

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Today: `main.rs::FAMILIES` tries nine `run` functions in turn, each with a string `match`; `bench_inventory.py` regexes those matches out of the
source, with its own lists `ALIASES`, `FEATURES` and `PEERS`; TOML names target, features, `uses`; Lua names the command again and copies each parameter into argv
by hand; Lua lists the report keys it needs. The last contract is checked by nothing: the Lua tests feed report blocks they made up, nearly all in the *unframed*
format that `result.lua` calls historical (only one test in `tests/ws.lua` uses the current frame), and `serving.rs` notes that "no gate runs a bench". I compared the
`REQUIRED` lists with the Rust by eye and found no mismatch, but renaming a key would pass the gate and fail the next bench run.

Proposal, a big rewrite of the boundary and not of the workloads:

```
Bench {
  name, family, summary,
  params: Params type  -> name, unit, min, max, choices, default, fixture binding
  rules:  typed predicate + message, in a form that can be printed as Lua
  needs:  Isolation, features, Platform, observer, cpu mask
  peer:   Option<PeerRole>
  report: keys with type, unit, provenance, and condition ("only with mode evict")
  run:    fn(Plan, &mut Setup) -> Result<Record, Failure>
}
```

- A small binary beside `straumr-fixtures` writes the projections: the `params.*` and `features` lines in TOML, `validate`, argv and `REQUIRED` in Lua. The gate
  compares them, as it does now for `ws-messages`. `ws_workload.py`, `sftp_errors`, `ALIASES`, `PEERS` and the dispatch regexes go away.
- Scripts keep what is theirs: default amounts of work, checks between figures, and the header prose, which is excellent and should stay.
- Note one constraint that the code only hints at: scripts come from the working tree and drive instruments built from *older* commits (`--commit`,
  `[[bench.*.before]]`). That interface is versioned for the report (`@straumr-v1`) and not for argv. Compatibility decisions are therefore scattered as
  oddities: `mlkem --set` has only the choice `1024`, `sftp-idle` has a driver without a default "so that runs from before it was there still pair", `result.lua` accepts
  bare lines. Giving the instrument a `describe` command that prints its registry entry would let `result.lua` ask an old child what it takes, and say
  "this revision has no parameter X" instead of "unknown argument".

## STR-370 - A runner of benches that owns the sequence

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

About forty workloads write out: parse, finish args, isolate, pin, observe, start phases, start peer, warm up, open, close, collect, finish peer, finish phases, put. The order
varies without a reason: `pki` and `sftp` start the phases before reading arguments, `crypto` between arguments and fixtures, `http_client` after isolation. So `setup_ms` is not
the same thing across families, and BUG-162 happened. `server/load/serving.rs::run(Plan)` shows what it looks like when it is owned once. The four benches on top of it are the
clearest in the crate. Generalize that.

## STR-371 - One module for the peers of benches

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`process.rs` owns starting, reaping and bounded lines. Above it nine peers have a protocol each: `port N` (`http`, `ws`), `port N heads D` / `gathered N` / `snapshot R`
(`http_client`), `ready/go/held/release/done/probe/k=v/end` (`server/load`), orders echoed back (`server/idle`), `name=port` and `counts/restart` (`proxy`), key=value at exit and single bytes
for phases (`ws/rest`), `workers=`/`broadcast_ms=` (`ws/idle`), a framed socket (`tls_stream/idle`), `!` on a TCP connection (`sftp` holders). Two of them copy whatever key the peer
prints straight into the report (`ws/peer.rs::Peer::finish`, `stats::put_all`), so a peer can add, or collide with, any key of the measured side. Twelve call sites find
`current_exe` for themselves.

Wanted: `Peer<Plan, Command, Event>` with serde lines, the role as an enum, a `Hello { ports }`, and results that are typed and merged under a `peer_` namespace. The
peer roles should also leave the list of public subcommands.

## STR-372 - Boundaries between the bench families do not follow the seams

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- `http`/`http_client` are two client families with their own `Peer`, `Dialer`, `Wire`, `config` and `finish`; `http` also has two *server* benches (`http-reply`,
  `http-compress`) and a codec (`hpack-decode`). By seam: `http_client` (all client benches, on the independent origin, BUG-172), `server` (reply, compress, idle, load), and
  `codec` for `hpack-decode` with `sftp-decode --arm decoder`.
- `ws-idle` lives in `ws/idle.rs`, but in `benches-http.toml` and `benches/http/`; `server-idle` in `server/idle.rs`, but in the same two `http` places. A comment in
  `benches-ws.toml` points the reader to the other file.
- `server/load/cancel.rs` is in-memory and shares nothing with `load`, yet is Linux-only because the module is.
- TLS is split into `crypto` (sessions in memory) and `tls_stream` (drivers), which is a real seam, but the common half (identity, policies, pump: CON-206, CON-207) belongs to neither.
  `data.tls_identity` lies in `benches-crypto.toml` though three other families bind it.
- `--end early` in `http-cancel` (Tokio only, in rounds), `mode` in `server-connect`, `arm` in `sftp-decode` and `case` in `sftp-idle` are different benches behind one name: other parameters, other
  report keys, other defaults. With a registry they can be separate entries sharing code. The scripts would lose most of their conditional checks.

## STR-373 - `common.rs` of the benches and the library split

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`common.rs` holds the frame format, FIFO markers, phases, quantiles, a parser of peer counters, sample budgets, observer checks, fixture reading with its limits, scratch directories
and `write_new`. Suggested: `record`, `window` (phases, markers, `alloc`), `stats` (rank, latencies, histogram, from `server/load/stats.rs` too), `fixture` (reading, manifests, `KeyKind`,
`TlsFixture`), `peer` (`process`, STR-371), `isolation` (`network` and `proxy/isolate`), `host` (`procfs`, `pin`). `lib.rs` exists only for the fixture author, so `process`, `network` and the rest are
compiled into the binary, and modules reach the library both as `crate::common` and as `straumr_bench::procfs`. Put everything but the workloads into the library.

`server/idle.rs` (926 lines) is five things: plan, three servers, their handlers, a `/proc` sampler, the observation. The sampler and the server starters have siblings in `load/serving.rs` and
`http/reply.rs::Running`; these are three answers to "start a server of either kind and stop it".

## STR-374 - Fixtures of the benches have three homes, and their bindings repeat the layout

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- The committed inputs have three homes: `devtools/bench/fixtures`, `benches/http-client/fixtures` (the compressed forms of a file in the first) and `benches/proxy/*.pac`. Only the first is
  written, staged and validated by `straumr-fixtures`, and nothing ties `roads.json.gz` to `roads.json` before `http-decode` runs.
- The TOML bindings of the fixtures (well over a hundred `file =` entries with a table header each) repeat the directory layout that `fixtures.rs` creates. They can be projected from the generator's own table (STR-369).

## STR-375 - Tests of the benches follow the accident

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Many Rust tests here are named `peer_*` whether they concern a peer or not (`peer_ranks_agree_at_boundaries`, `peer_usage_is_distinct_from_runtime_failure`,
`peer_public_arithmetic_agrees`), apparently for a filter. The name says how they are selected, not what they check. The Lua tests mirror each script's copy of the argv. With STR-369 and STR-361 most become
unnecessary, and the test worth having becomes possible: run every registered bench in process with its smallest plan, for real, and hold the record against its declared contract. The
in-memory workloads (`crypto`, `pki`, `hpack-decode`, `http-compress`, `ws-*` and `tls-stream` in memory, `sftp-*` over `io`, `server-cancel`) need neither network nor namespaces for that and would take seconds.

## STR-376 - Smaller observations on the benches

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- `match` on strings after `args.choice` always ends in `_ =>` for the last choice (`"shake128"`, `"decapsulate"`, `"multipart"`, `"unread"`). A choice added to the list and not to the match runs the last arm
  under the new name. `ws/shape.rs::choices!` generates enum, parser and spelling together. Use that, or the table style of `KINDS`/`ENDS`, everywhere.
- `--identity` is bound also with `--tls no` in `http-*` and `server-*`. It changes nothing then, but splits runs that did the same into groups that do not pair.
- `tls_stream/idle.rs::certificates` splits concatenated DER with two-byte lengths only, `pki.rs::split_der` handles all lengths. Same job, different acceptance.
- `crypto.rs::count_records` and `tls_stream/transport.rs::Walker` both count TLS records. The first is quiet about a partial record.
- `tls_stream/connect.rs` reads all threads with `threads_with_prefix("")`. A function named for that would say it.
- `MOST_WORKERS = 4` in `tls-connect.lua` copies `WORKERS`, `TOLERANCE_MS` in `server-idle.lua` copies `TOLERANCE` ("As in the instrument").
- `http/clock.rs`, `sftp/open.rs::Counted` and `straumr-test-support::clock` each count timers. The first reports fired and cancelled ones, which the SFTP one could use: `timers_armed` alone was not enough for `http-idle`, as its header tells.
