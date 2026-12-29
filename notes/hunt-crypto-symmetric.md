# Design reading: symmetric cryptography of straumr-crypto

Scope: `crates/straumr-crypto/src`: `cipher/`, `hash/`, `kdf/`, `rng/`, `cpu.rs`, `cpu/`, `ct/`,
`zeroize.rs`, `memcheck.rs`, `tuning.rs`, `probe.rs`, `bench.rs`, `fixture_drbg.rs`, `locks.rs`,
`test_util.rs`, `lib.rs`, and `wycheproof/{aead,mac_kdf,common}.rs`. Paths below are relative to
that directory unless they start with `crates/`, `devtools/` or `scripts/`.

Everything here comes from reading. Nothing was built, run or measured. Not read closely:
`cipher/aes/gf.rs` and `cpu/ops_x86.rs`. "TLS" sites are cited only where a question led there.

## Summary, most important first

| # | Finding | Kind |
|---|---|---|
| B1 | On AArch64, `Ghash::blocks` passes `&[[u8; 16]]` to a function that takes `&[u8]`. As read, the crate does not compile there | Bug |
| B2 | The Wycheproof bad-padding vectors run against a copy of `pkcs7_unpad` in the test file, not against the shipped one | Test gap |
| T1 | "Whole blocks" is a type that is dropped and rebuilt several times per call. B1 is one result | Type |
| D1 | The choice of a kernel is made at three different times, and its result has five vocabularies | Decision |
| S1 | `cipher::aes` and `cipher::gcm` depend on each other, because a block cipher key carries GCM's plan | Structure |
| T2 | Seal or open is a `bool` with both polarities, though a `Direction` type exists | Type |
| T3 | Tags: `AeadTag` has a variable-time `==`, `MacTag` is not wiped, and four sites compare tags | Type, decision |
| T4 | A nonce that must be used once is `Copy` and has a public constructor. The counting is in TLS, twice | Type |
| D2 | A comparison becomes a mask in at least five ways, and every mask is a bare `u64` | Type, decision |
| D3 | Two implementations decide what makes a wipe stick, and kernel wipes are calls, not guards | Decision |
| D4 | `ZeroizeOnDrop` is asserted by hand and already disagrees with the types | Decision |
| S2 | Kernel observation, 250 lines of it, sits inside the production file `fused_x86.rs` | Structure |
| S3 | `hash/` is laid out by history, so SHA-2 kernels are in three different places | Structure |
| O1 | ML-DSA does not use the batched Keccak that ML-KEM has | Missed use |

The base is strong. The CPU tokens, `entry!` and `isa_ops!`, the `Rollback` guard, `AeadKey` with its
algorithm inside, and the level harness with `expect(Level, Kernel)` are the right shapes. Most
findings below are places where the rest of the code stops short of what these already do.

---

## Bugs and gaps

### B1. The AArch64 GHASH call has mismatched types

- `cipher/gcm/ghash/mod.rs`, `Ghash::blocks(&self, acc, blocks: &[[u8; 16]])` has the arm
  `Engine::Pmull { isa, table } => hw::ghash_blocks(*isa, x, table, blocks)`.
- `cipher/gcm/ghash/pmull_arm.rs` declares
  `fn ghash_blocks(x: u128, hpow: &HTable, blocks: &[u8]) -> u128`.

There is no coercion from `&[[u8; 16]]` to `&[u8]`. The x86 arm beside it calls
`blocks.as_flattened()`, and this one does not. So the crate should fail to compile on every AArch64
target, macOS included.

Why nothing local shows it: the `aarch64`, `macos` and `macos-all` sweeps in `brokkr.toml` are
`when = "off"`, and the macOS workflow is started by hand.

To confirm: `brokkr clippy --sweep aarch64`. The best repair is not `.as_flattened()` at the call but
T1: give `ghash_blocks` and its kernel the parameter `&[[u8; 16]]`. The kernel's first act is to
rebuild exactly that with `as_chunks::<16>()`.

Worth deciding separately: whether a type check of the `aarch64` sweep should be part of the gate for
changes under `cipher/`, `hash/` and `cpu/`. The Arm kernels are compiled nowhere else.

### B2. Shipped PKCS#7 unpadding is not under the Wycheproof vectors

`wycheproof/mac_kdf.rs` defines its own `pkcs7_unpad` and `pkcs7_pad`. `cbc_case` (the
`aes_cbc_pkcs5` vectors, whose invalid cases are largely about padding) and `pbes2_case` call those.
The constant-time `cipher::pkcs7_unpad`, which `keys::pbes2` ships, is reached only by
`pbes2_pkcs8_check`, and that one asserts success for every case it is given.

So a wrong accept in the shipped function would leave the invalid vectors green: they test the test.
The unit test in `cipher/cbc/pkcs7.rs` is thorough, which lowers the risk but not the point.

Do: call `crate::cipher::pkcs7_unpad` in both. If an independent oracle is wanted, assert that the two
agree.

### B3. Smaller things noticed

- **The label `keccak_x4` reports `avx512-8way`.** `hash::selected_kernels` pairs that name with
  `batches::widest()`. The name dates from one width. The bench scripts read `kernel_keccak_x4`, so
  both ends need the change.
- **Portable AES-GCM opens compute `E_K(J0)` twice.** `Gcm::open_fused` computes `tag_mask` before
  `fused_bulk` says that there is no engine, and then `decrypt_j0` calls `Gcm::tag`, which computes it
  again. The order is deliberate for the fused path. Choosing the engine first (S1) removes the waste.
- **The tag mask is wiped in one place only.** The comment on `Gcm::tag_mask` says that the mask gives an
  equation in `H` and is wiped like keystream. The byte buffer is. The `Mask(u128)` returned is `Copy`
  and nobody wipes it. The same holds for `h` in `Ghash::new`. Either wipe them or limit the claim.
- **Stale comments.** `try_encrypt_decrypt_roundtrip` in `cipher/chacha20poly1305.rs` says it agrees
  "with the panicking API", which is gone, and it compares `try_encrypt` with itself. The header of
  `hash/legacy.rs` says that its functions come from straumr-proxy, which now calls this crate.
  `ghash_serial_ref` and its test refer to `Ghash::update` and `Gcm::encrypt`, which do not exist.

---

## 1. Axes that should be types

### T1. Whole blocks

The fact "this is a whole number of blocks" is established, thrown away and established again:

| Path | What happens |
|---|---|
| `AesKey::encrypt_blocks(&mut [[u8; 16]])` | `aes::crypt_blocks` flattens it to `&mut [u8]`. `soft`, `x86` and `arm` each rebuild it with `as_chunks` |
| `Ghash::blocks(&[[u8; 16]])` | Flattened for x86, not for Arm (B1). `ghash_kernel` asserts a multiple of 16 |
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

### T2. Direction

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

### T3. Tags and other secret outputs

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

### T4. Nonces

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

### T5. The ChaCha20 counter

GCM has `Initial`, `GcmCounter`, `Mask` and `LengthBlock`, so its counters cannot be mixed up. ChaCha20
passes `counter: u32` everywhere: `block`, `apply_keystream`, `try_apply_keystream`, `keystream16` and
five kernels, which also return `(usize, u32)` for "bytes done" and "next counter". Block 0 is the
Poly1305 key, and only the constants `KEY_BLOCK` and `PAYLOAD` keep it apart from the payload.
`apply_keystream(nonce, 0, buf)` compiles and gives that key away.

The nonce loses its type too: `Nonce96` becomes `&[u8; Nonce96::LEN]` in every ChaCha20 signature and
`&[u8; 12]` in the kernels.

Do: a `BlockCounter` whose only public start is the payload, with `one_time_key(nonce)` as the one user of
block 0. Kernels return the untouched tail and the next counter, which is what `Progress` already is.

### T6. Keccak's rate and domain

`Keccak::new(rate: usize)` and `finalize(pad: u8)` take the two halves of one parameter set at different
times. `0x06` is written twice in `sha3.rs`, SHAKE's `0x1F` is a constant, and 136 serves both SHA3-256
and SHAKE256. `KeccakXn::new(kernel, msgs, pad: u8)` is a second copy of the pairing, and it checks its
const parameter `RATE` with a run-time `assert!`.

Do: sealed marker types such as `Sha3_256Params` with `RATE` and `DOMAIN`, used by `Keccak<P>`,
`KeccakXn<K, L, P>` and `Digest`. The rate check becomes a `const` assertion. An unfinished sponge and a
squeezing one become two types, which removes `squeeze_offset` from the first and the flag `fresh`
from the batch.

### T7. A keyed HMAC state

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

### T8. Randomness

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

### T9. PBKDF2's iteration count

`keys::pbes2` validates a `NonZeroU32`, calls `pbkdf2(.., count.get(), ..)`, and `pbkdf2` makes a
`NonZeroU32` again and can return `Error::ZeroIterations`. PBES2 therefore carries an
`Error::Kdf(Pbkdf2Error)` whose causes cannot occur: the count is nonzero, and the output is a fixed
32 bytes. Take `NonZeroU32`, add `pbkdf2_array::<N>` in the manner of `Prk::expand_array`, and both
errors go.

`Salt` is a type, while `password`, `ikm` and `info` are `&[u8]`. `Password` exists, but in
`keys::pbes2`. It belongs in `kdf`.

### T10. Thresholds without a unit or a sense

`tuning.rs` is a good owner, but all of its values are `usize`:

- `CHACHA_AVX512`, `CHACHA_AVX2`, `CHACHA_XMM` and `CHACHA_NEON` are the largest input left to scalar
  code, compared with `>`.
- `POLY_IFMA`, `POLY_AVX2`, `stripes::FOUR` and `stripes::TWO` are the smallest input for a kernel,
  compared with `>=`.
- `SHA512_AVX2_BLOCKS`, `CBC_BLOCKS` and `GCTR_BLOCKS` are in blocks.

Someone tuning these will get one wrong by one unit or one byte. Two newtypes suffice, `MinBytes` and
`MinBlocks`, each with `admits(len)`, and one sense throughout.

### T11. CPU levels by name

`cpu/levels.rs` generates `Level::SANDYBRIDGE` and the other constants, and `Coverage::expect` takes
them. But `with_level`, `named` and the probe's `at_level` take `&str` and panic on a typo, so
`named("sandybridge")`, `named("haswell")`, `with_level("portable", ..)` and the lists in
`aes/mod.rs`, `gcm/mod.rs` and the TLS probe are spelled by hand. Pass `Level`. For the probe, export the
constants. Only the environment variable needs parsing.

`Features(u32::MAX)` stands for "no cap" in `HOST`, in the thread's `CAP` and in four comparisons. It is
a sentinel beside real sets, and `Coverage::expect` compares a level's name with `HOST.name` to deal with
it. An `enum Cap { None, To(Level) }` says it.

---

## 2. Decisions made in more than one place

### D1. Which kernel runs

**When it is decided.** The question has three answers:

| Primitive | Decided |
|---|---|
| AES, GHASH, GCM | At key expansion, stored in `aes::Backend` |
| ChaCha20, Poly1305 | Features at key creation, the kernel per call by length |
| SHA-1, SHA-256, SHA-512 | At every compression call (`ShaIsa::get`, `Avx::get`, `x86_backend`) |
| Keccak batches | At every `plan` |

In a release build they agree, since the CPU does not change. In tests with a capability level they do
not: an `Aead` keeps the kernels that it was made with, a `Sha256` changes in the middle of a message.
`at_every_level` documents this and asks suites to build their own keys. One rule, "a state holds the
kernel that it was made with", would remove the caveat. It also saves the token checks in the PBKDF2
loop, which today asks at each of its two compressions per iteration.

**The stitched AEAD** is decided in `ChaCha20Poly1305::stitched` (token, length and alignment), again in
`cipher::selected_kernels` (token), and in the test `compare_with_two_pass_reference` (token and length).
The length threshold, `PASS_BYTES`, is not in `tuning.rs`, whose header lists the structural widths that
are left out and does not name this one.

**What it is called.** There are five vocabularies for the same thing:

1. The labels of `kernels()`, such as `fused-xmm` and `avx2-8way`.
2. `levels::Kernel` constants, such as `GCM_XMM`, which exist only in tests.
3. The free text given to `report_kernel`, such as "Xmm tier vs portable" and "neon 2x4-wide".
4. The enum of each dispatcher (`Tier`, `Kernel` twice, `X86Backend`, `Backend` four times, `Batch`).
5. The strings that the Lua benches expect.

`kernels()` returns pairs of `&'static str`. Its one selective reader, `put_kernel` in
`devtools/bench/src/tls_stream.rs`, searches for `name == "gcm"` and silently reports nothing if that is
renamed. `vector_thresholds_select_the_expected_kernel` compares label strings to test a dispatcher.
The Poly1305 label says `scalar` for the one-, two- and four-stripe paths alike.

**The owner.** Make each dispatcher's enum the vocabulary. A `Primitive` enum and
`trait Selected { fn kernel(&self) -> KernelId }`, with `KernelId` declared in `entry!` beside the entry
point, outside tests too. Labels, reports and coverage then all come from the declaration, and
`kernels()` returns `[(Primitive, KernelId)]`. Both of its callers are under `cfg(straumr_bench)`, so it
can move to `bench.rs` and leave the public API.

### D2. From a comparison to a mask

`ct/barrier.rs` rightly owns the barrier. Above it, the step from "is it equal" or "is it nonzero" to an
all-ones mask exists many times:

- `barrier::eq_mask(a, b)`, with two barriers.
- `limb_mask(Choice)`, on `mask_from_bit`.
- `mask_from_bit(j.ct_eq(&digit).unwrap_u8() as Limb)`, which is `limb_mask` spelled out, in
  `ec/weierstrass.rs` (`ct_lookup`) and `ec/weierstrass/p384.rs` (`gather`). The latter calls
  `limb_mask` four lines earlier.
- `last_nonzero::nonzero_mask`, and `Choice::to_mask_u8`.
- `impl_cond_select_uint!`, which negates `opaque(bit)` itself, so the test counter `count_masks` does
  not see it.

The nonzero test `(x | x.wrapping_neg()) >> (BITS - 1)` is written in `Choice::from`, the `ct_eq` macro,
`eq_mask` and `nonzero_mask`.

For `const` code there are two answers that disagree: `barrier::const_mask_from_bit` uses `black_box`,
and `mask_from_bit_const` in `ec/p256_field.rs` has no barrier and a comment saying that it never sees a
secret. Nothing enforces the comment, and the lint `ct-barrier-owner` does not match it.

All of them return `u64`, as do bits, borrows and limbs. `mask_from_bit` takes any `u64` and looks at the
low bit, so handing it a mask or a word goes unnoticed. `Fe` selection takes `mask: u64`, where 1
instead of all ones would be a silent wrong result.

**The owner.** `ct` gets `Mask(u64)`, made only from a `Choice` or by `Mask::equal` and
`Mask::nonzero`, with `select`, `and` and `apply_to(&mut [u64])`. Raw bits enter through
`Choice::from_low_bit`. For constants, `barrier::public_const_mask` with that name. The consumers in `ec/`
and `bignum/` belong to another reader, but the type belongs here.

### D3. What makes a wipe stick

`straumr_base::wipe` fills a range and lets an empty `asm!` block read it, and its header explains why
volatile stores were given up for ranges. `cpu::wipe` in `cpu/memory.rs` does volatile stores of each
vector and a fence, because `Zeroize` cannot take a vendor vector type. `Option<Z>::zeroize` adds its own
fence. Both headers mention the exception, so this is known, but it remains two answers to one question,
and one gained a better method that the other did not.

`cpu::Vector` is already an `unsafe trait` with the promise that any bits are valid. Export an
`unsafe trait AnyBits` from `straumr_base::wipe`, make it a supertrait of `Vector`, and let `cpu::wipe`
call the one implementation. The test counter stays in the wrapper. Check the result in the benches,
since these run once per kernel call.

**Which locals are wiped** is decided anew in each kernel, by calls at the end: `encrypt_many`,
`ctr_run`, `ghash_run`, `gcm_kernel`, `fused_kernel`, the ChaCha20 kernels, both Poly1305 kernels and
`WordBuffer::wipe`. `Stitch` alone has a `Drop`. A new early return leaves key material behind and no test
fails, because tests count vectors on the normal path. `cpu::Wiped<[V; N]>`, a guard with `Deref`, moves
this into the declaration. If the generated code suffers in a hot loop, that kernel can keep the call
and say why. `KeccakXn` has a `Drop` for its interleaved states, whose comment says so. Neither
permutation kernel wipes its 25 vectors, and nothing says whether that is meant. ML-KEM feeds secret
seeds through them.

### D4. Which types wipe themselves

`ZeroizeOnDrop` is a marker with no methods, implemented by hand beside, not because of, a `Drop`. Its
documentation says that code can rely on it. The list has drifted:

| Marked | Wipe themselves and are not marked |
|---|---|
| `HmacKey` | `Hmac`, `PreparedHmac`, all digests, `Shake128`, `Shake256`, `Prk` |
| `Gcm`, `AesKey`, `Aes128`, `Aes256`, `ChaCha20`, `Cbc` | `AeadKey`, `Aead`, `ChaCha20Poly1305`, `Poly1305`, `Ghash`, `OneTimeKey` |
| `EcdsaPrivateKey`, `EcdhPrivateKey`, `X25519PrivateKey`, `RsaPrivateKey` | The ML-DSA `PrivateKey` and the ML-KEM decapsulation keys have no marker |

`Digest` is documented as "sealed to hashers that wipe their state on drop", which the bound does not
say. The test `unfinished_hashes_and_keyed_states_have_drop_glue` checks `needs_drop`, which is true of any
type with a `Vec` in it.

The rule against printing secrets has the same shape. `secret_debug::Check` in `lib.rs` is applied by hand
to five key types. `AeadKey`, `Prk`, `HmacKey`, `HmacDrbg` and `PreparedHmac` rely on nobody deriving
`Debug`.

**The owner.** One macro `secret_type!` that checks at compile time that the fields wipe
(`fn wipes<T: ZeroizeOnDrop>()` for each), implements the marker and forbids `Debug`, or implements it as
redacted. `Digest: ZeroizeOnDrop` as a supertrait. Or delete the marker, if nothing generic is going to
use it: only tests bound on it now.

### D5. PKCS#7 padding

Three places know the rule. `cipher::cbc::pkcs7::pkcs7_unpad` checks it, `keys::pbes2::encrypt` applies it
inline (`BLOCK_LEN - len % BLOCK_LEN`, `repeat_n`), and `wycheproof/mac_kdf.rs` does both for itself (B2).
The envelope also checks for "nonempty and a multiple of 16" before `Cbc` and `pkcs7_unpad` check the same.

`cipher` should offer `cbc_pad_encrypt(key, iv, Zeroizing<Vec<u8>>)` and `cbc_decrypt_unpad(..)`. Then
`Cbc`, `InvalidLength` and `pkcs7_unpad` are private to `cipher`, `pbes2` has two symmetric arms for GCM
and CBC, and the vectors run through what ships. The one deliberate exception, checking the length before
paying for PBKDF2, stays in `pbes2`.

### D6. Which AArch64 targets have SIMD

ChaCha20 gates its kernel on `all(target_arch = "aarch64", target_feature = "neon")`, at some fifteen
places, plus `mod ops_arm` in `cpu.rs` and `CHACHA_NEON`. The reason given is that soft-float targets reject
`#[target_feature(enable = "neon")]`. The AES, GHASH, fused GCM, SHA-1, SHA-256 and SHA-512 kernels are
gated on `target_arch = "aarch64"` alone, and all of their features imply `neon`.

So the two halves disagree, and the careful half achieves nothing: a target that refuses the one refuses
the others. The target that the comment names has no `std` either, which this crate needs. Drop the
condition, or decide it once in `cpu.rs` by not declaring any AArch64 token there and have every kernel
follow. The first is right unless such a target is wanted.

### D7. Which kernels are token-passing

`entry!` tells them apart by `=>` and `=`. The lint `crypto-token-kernels-import-no-intrinsics` in
`brokkr.toml`, which enforces the rule that makes them sound, has a hand-written list of four files, all
of them for GCM. The other token-passing kernels are not in it: `chacha20/{simd,simd512,xmm,neon}.rs`,
`poly1305/{simd,ifma}.rs`, `chacha20poly1305.rs`, `keccak_batch.rs` and `sha256::xmm`, nor those in `ec/`
and `bignum/`. They follow the rule today, as far as I read them.

This matters because `cpu.rs` presents the rule as part of the proof. If kernels are filed by kind (S3),
the lint can go by directory.

### D8. What counts as an observed build

`any(test, straumr_probe)` and `any(test, straumr_bench, straumr_probe)` appear 34 times in four files of
this scope. Each site decides again which builds can mask the CPU and which can see kernels run. Two
modules would hold them: `cpu::masked` (the cap, the levels, the environment) and `cpu::observed` (traces
and counters), each with an empty twin for other builds, as `ct::reveal` already does.

### D9. Smaller ones

- **The kernel label for SHA-1** is worked out in `hash::selected_kernels` with three `cfg` arms. All other
  digests have `selected_kernel` beside their dispatcher.
- **SHA padding** is written out by hand in the tests of `sha1.rs`, `sha256.rs` and `sha512.rs`. As oracles
  they are fine. I mention it only so that nobody merges them with `MdBuffer::pad`.
- **CPU levels in scripts.** `scripts/check_workspace.py` reads `levels.rs` with a regular expression to
  check the names in the bench configuration. It works because the file is formatted as it is. A test
  that prints the table for the script to compare would survive a reformat.
- **Non-x86 levels** repeat five x86 names as empty rows in a second `profiles!`. Adding a level that
  the benches use means editing both, and only the script notices.

### Checked, and not a problem

- ChaCha20's range check in `check_len` and in `try_apply_keystream` both use `chacha20::capacity`. One
  answer, checked twice.
- `Prk::MAX_OUTPUT_LEN` is the only statement of HKDF's bound, also for the TLS exporter.
- `HashId`, `with_digest!`, PBES2's `Prf` and TLS's `HashAlg` are different sets on purpose.
- `aes_gcm_accelerated` asks the dispatcher itself, so the suite order cannot drift from it.

---

## 3. Structure

### S1. Untie AES from GCM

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

### S2. Move observation out of the kernels

Over 40% of `cipher/gcm/fused_x86.rs` is not the kernel: `Completions`, the thread-locals, `slot`,
`completed`, `GcmBlocks`, `gcm_at_every_level` and four tests that stand at the top level instead of in
`mod tests`. `completed` runs inside the kernel, between the last store and the arming of the rollback,
and needs a comment that it must not panic.

Put them in `gcm/observe.rs`. Better, count in `entry!`, which already reports entries through
`levels::entered` in tests. If an entry also reported the length it was given, `GcmBlocks` could be a
general `KernelRuns` for every primitive, and the kernels would contain no test code.

### S3. One layout for kernels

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
gives D7 its directory rule. `hash/mod.rs` today holds the traits, the registry macros, the label report
and the sealing, which `digest.rs` and `registry.rs` would separate.

### S4. `zeroize.rs` is three modules

It has the wiping traits, the containers for exported keys (`SecretBytes`, `SecretPem`) and
`SharedSecret`, whose comment says "Here because both `ec::x25519` and `mlkem` return it". Make a
`secret/` module: `wipe.rs` (`Zeroize`, `Zeroizing`), `export.rs` and `agreement.rs`, with the macro of D4.

`SharedSecret` also has `DerefMut` to `[u8]`, while its neighbours are read-only so that nothing changes a
secret in place. Remove it unless a caller turns up that needs it.

### S5. Dependency edges that point up

- **`hash` depends on `der`.** `HashId::oid` returns `der::Oid`, so digests need the DER module.
  Object identifiers are how others name an algorithm. Put `HashId -> Oid` into `algorithm_oid.rs`,
  which already depends on `der`.
- **`poly1305` depends on `chacha20poly1305`** for `OneTimeKey`, and the AEAD depends on `poly1305`. The key
  type belongs to the authenticator that consumes it. The AEAD is then its only maker by visibility.
- **`cipher` returns errors from several files.** `InvalidLength`, `TagMismatch` and `CounterOverflow` in
  `cipher/mod.rs` each have one producer. Move them there.

### S6. `fixture_drbg.rs` and `test_util.rs` are shared by path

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

### S7. Tests

- **`gcm/mod.rs` is about 40% code.** Known answers, differential tests and x86 tier tests are in one
  module of nearly 700 lines, with `cfg` on imports. Move them to `gcm/tests/{vectors,engines}.rs`.
- **Each `expect` chain repeats full paths** such as `crate::cpu::levels::Level::WESTMERE`, and most suites
  end with `let _ = ran;` for other architectures. If `Coverage` took a table of
  `(Level, Kernel)` rows that is empty where there are no kernels, both would go.
- **Which kernels have to be covered is listed by hand in each suite.** A new kernel without an `expect` is not
  noticed. With kernel identities declared by `entry!` (D1), one test could compare "all declared" with
  "all expected". Entries without an `@ID` exist already: the three in `pmull_arm.rs`.
- **`cfg(test)` API on production types:** `Gcm::{j0, encrypt_with_variable_nonce,
  decrypt_with_variable_nonce, validate_nonce}`, `AesRounds` and the hardware `aes_round` entries. The
  last two test one round that nothing else uses. The key schedules and FIPS vectors cover the
  permutation, so I would delete them. If something needs a single round, I did not find it.

---

## 4. Opportunities outside the three questions

### O1. ML-DSA does not use the Keccak batches

`hash::batches::plan` and `KeccakXn` run four or eight SHAKE streams at once. Only `mlkem/sampling.rs` uses
them. `mldsa/sample.rs` absorbs and squeezes one stream at a time in `matrix`, `noise` and `masks`.

ML-DSA expands k x l matrix entries, 30 for ML-DSA-65 and 56 for ML-DSA-87, at two sites
(`mldsa/mod.rs` and `mldsa/sign.rs`). Each is a one-block input, the case that `KeccakXn` handles.
`gen_matrix_batched` in ML-KEM is close to what is needed. This helps only CPUs with AVX2 or more and does
nothing for Sandy Bridge.

The API should improve first: `Batch::Eight` and `Batch::Four` make each caller match on the CPU and call
`first_chunk_mut::<LANES8>()`. A `shake128_each(inputs, |stream, block| ..)` would hide the widths, and the
`x86_64` conditions in `sampling.rs` with them.

### O2. Portable GHASH

`ghash/soft.rs` does 128 steps with two masks per step, so 256 passes through the barrier for each 16-byte
block. That is what makes AES-GCM so slow without PCLMULQDQ or PMULL. The TLS default order avoids it,
but a peer that offers only AES-GCM, or a PBES2 file, does not. BearSSL's `ghash_ctmul64` is constant time
through integer multiplication with holes, and BearSSL is already among the credited sources in
`LICENSES/`. It needs a constant-time 64-bit multiply, which the portable Poly1305 already assumes. The
bitwise version would remain as the oracle.

### O3. Two GHASH representations on x86

`clmul_x86.rs` works in the POLYVAL form, `gf_mul_x86.rs` in the older shifted form, and `Engine::Clmul`
stores `h` beside the table for the second. The header of `gf_mul_x86.rs` names the benchmark that would
decide whether it can go. A one-block call of `ghash_chunk::<Xmm>` with the last table entry would do. That
benchmark is worth running: a file, a kernel, an entry point and a stored secret depend on it.

---

## 5. Suggested order

1. B1 and B2. Both are small, and the first blocks a platform.
2. T1 with S1: blocks as types, and the GCM engine chosen once. They touch the same lines.
3. T3, D4 and S4: the secret types. `AeadTag`'s `PartialEq` can go at once.
4. T2, T5, T6 and T7: one primitive at a time, each covered by the existing differential tests.
5. D1 with S2 and S3: kernel identities, then the move of files. This is the largest and mostly mechanical.
6. T4 and T8: they change what straumr-tls sees and should be agreed with whoever has that scope.
7. D2: `Mask` in `ct` first, then the consumers in `ec/` and `bignum/`.

O1 to O3 stand alone.
