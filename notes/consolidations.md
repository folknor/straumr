# Consolidations from the design hunt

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

One decision that is answered in more than one place. The unit of an entry is the question.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## CON-001 - Which kernel runs

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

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

## CON-002 - From a comparison to a mask

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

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

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

| Function | Returns `a` when the mask or bit is |
|---|---|
| `ConditionallySelectable::conditional_select` for `Uint` (`bignum/uint.rs`) | true |
| `select` in `bignum/montgomery.rs` | one |
| `Fe::select` and `Niels::select` (`ec/curve25519`) | all ones |
| `select` in `ec/p256_field.rs` | **zero** |
| `select` in `ec/curve25519/ifma.rs` | **zero** |

All five are called `select` or nearly so, take `(a, b, mask)` and run on secrets. Within the X25519
backend the portable and the IFMA versions of the same comb use opposite conventions. Today each call
is correct. A move of code between these files is where that ends.

Proposal: a `Mask` type in `ct::barrier`, made only by `mask_from_bit` and `eq_mask`. This also
turns "`mask` must come from `mask_from_bit`" (the documentation of `Fe::select`) into a type. Use
one polarity, or name the arguments in the function (`if_set`, `if_clear`).

`OddScalar::digit_w` in `ec/p256.rs` returns `(u64, u64)`, a table index and a sign mask. Those two
want a struct for the same reason. `negate_result: u64` is a mask too.

## CON-003 - What makes a wipe stick

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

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

## CON-004 - Which types wipe themselves

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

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

## CON-005 - Who knows the rule of PKCS#7 padding?

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Three places know the rule. `cipher::cbc::pkcs7::pkcs7_unpad` checks it, `keys::pbes2::encrypt` applies it
inline (`BLOCK_LEN - len % BLOCK_LEN`, `repeat_n`), and `wycheproof/mac_kdf.rs` does both for itself (BUG-002).
The envelope also checks for "nonempty and a multiple of 16" before `Cbc` and `pkcs7_unpad` check the same.

`cipher` should offer `cbc_pad_encrypt(key, iv, Zeroizing<Vec<u8>>)` and `cbc_decrypt_unpad(..)`. Then
`Cbc`, `InvalidLength` and `pkcs7_unpad` are private to `cipher`, `pbes2` has two symmetric arms for GCM
and CBC, and the vectors run through what ships. The one deliberate exception, checking the length before
paying for PBKDF2, stays in `pbes2`.

## CON-006 - Which AArch64 targets have SIMD

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

ChaCha20 gates its kernel on `all(target_arch = "aarch64", target_feature = "neon")`, at some fifteen
places, plus `mod ops_arm` in `cpu.rs` and `CHACHA_NEON`. The reason given is that soft-float targets reject
`#[target_feature(enable = "neon")]`. The AES, GHASH, fused GCM, SHA-1, SHA-256 and SHA-512 kernels are
gated on `target_arch = "aarch64"` alone, and all of their features imply `neon`.

So the two halves disagree, and the careful half achieves nothing: a target that refuses the one refuses
the others. The target that the comment names has no `std` either, which this crate needs. Drop the
condition, or decide it once in `cpu.rs` by not declaring any AArch64 token there and have every kernel
follow. The first is right unless such a target is wanted.

## CON-007 - Which kernels are token-passing

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`entry!` tells them apart by `=>` and `=`. The lint `crypto-token-kernels-import-no-intrinsics` in
`brokkr.toml`, which enforces the rule that makes them sound, has a hand-written list of four files, all
of them for GCM. The other token-passing kernels are not in it: `chacha20/{simd,simd512,xmm,neon}.rs`,
`poly1305/{simd,ifma}.rs`, `chacha20poly1305.rs`, `keccak_batch.rs` and `sha256::xmm`, nor those in `ec/`
and `bignum/`. They follow the rule today, as far as I read them.

This matters because `cpu.rs` presents the rule as part of the proof. If kernels are filed by kind (STR-014),
the lint can go by directory.

## CON-008 - What counts as an observed build

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`any(test, straumr_probe)` and `any(test, straumr_bench, straumr_probe)` appear 34 times in four files of
this scope. Each site decides again which builds can mask the CPU and which can see kernels run. Two
modules would hold them: `cpu::masked` (the cap, the levels, the environment) and `cpu::observed` (traces
and counters), each with an empty twin for other builds, as `ct::reveal` already does.

## CON-009 - Smaller decisions of the symmetric code with two owners

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

- **The kernel label for SHA-1** is worked out in `hash::selected_kernels` with three `cfg` arms. All other
  digests have `selected_kernel` beside their dispatcher.
- **SHA padding** is written out by hand in the tests of `sha1.rs`, `sha256.rs` and `sha512.rs`. As oracles
  they are fine. I mention it only so that nobody merges them with `MdBuffer::pad`.
- **CPU levels in scripts.** `scripts/check_workspace.py` reads `levels.rs` with a regular expression to
  check the names in the bench configuration. It works because the file is formatted as it is. A test
  that prints the table for the script to compare would survive a reformat.
- **Non-x86 levels** repeat five x86 names as empty rows in a second `profiles!`. Adding a level that
  the benches use means editing both, and only the script notices.

## CON-010 - Does the public key in a private-key container belong to it, and what is it called if not?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

| Site | Accepts | Error |
|---|---|---|
| `ec/key.rs::check_public_point` (called for SEC 1 `[1]` and for PKCS#8) | either point encoding | `PublicKeyMismatch` |
| `ec/x25519.rs::from_pkcs8_info` | raw bytes | `PublicKeyMismatch` |
| `rsa/codec.rs::from_pkcs8_info` | PKCS#1 DER | `InvalidKey` |
| `mldsa/encoding.rs::from_pkcs8_info` | raw bytes | `InvalidKey { form: PrivateEnvelope, fault: Inconsistent }` |

They already disagree on the outcome: the same fault in the same field of the same envelope has three
names, one of which it shares with eight other causes. A fifth algorithm could leave the check out and
nothing would notice, since `PrivateKeyInfo` only hands the field over.

Owner: `keys::pkcs8`. The envelope reader should take the key and its accepted public encodings, and
return one `EnvelopePublicKeyMismatch`.

The check that the algorithm is the expected one is repeated the same way in four `from_pkcs8_info`
functions, with four `UnexpectedAlgorithm` variants, although `AnyPrivateKey::import` has just
dispatched on that identifier.

## CON-011 - Under which name is a DER fault inside a key filed?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- `keys/public.rs`: for EC and ML-DSA, `Error::Der(cause)` becomes `PublicKeyError::Der`. For RSA it
  stays `PublicKeyError::Rsa(Error::Der(..))`, and a test pins that.
- `keys/private.rs`: it stays inside the family for all four (`Ec(Der)`, `Rsa(Der)`, ...).
- `tls:tls/pki/rule.rs`: `of_rsa`, `of_ec` and `of_mldsa` flatten it again to `C::Der`.

The mapping `UnsupportedCurve -> UnsupportedAlgorithm` is also written twice, in
`keys/private.rs::ec_error` and in a closure in `keys/public.rs`.

They disagree today. Owner: one conversion per family beside `keys::Codec`, used by both directions.
With STR-032 done the algorithm modules would not see DER for envelopes at all, and most of this goes away.

## CON-012 - Does moving a private key leave a copy of it behind?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

| Secret | Kept |
|---|---|
| EC scalars (`ec/values.rs::SecretScalar`) | boxed from the start, "so moving the key leaves no copy behind" |
| ML-DSA (`Arc<Prepared>`) | behind an `Arc`, but the seed is first built on the stack |
| RSA limbs | on the heap (`Limbs`) |
| RSA blinding seed (`Blinding::seed: Zeroizing<[u8; 32]>`) | **inline** in `RsaPrivateKey` |
| `X25519PrivateKey { scalar: [u8; 32] }` | **inline** |
| `MlKem768DecapsKey`, `MlKem1024DecapsKey` | **inline** (2400 and 3168 bytes) |

The callers fill the gap where they thought of it. `tls:tls/crypto/kex/ecdhe.rs` boxes X25519 and says
so: "that of X25519 is boxed for it, and those of the NIST curves have an allocation of their own".
`tls13.rs` boxes the ML-KEM keys. Nobody does it for `AnyPrivateKey::X25519`, whose key moves through
`from_pkcs8_info`, `import`, `finish` and `LoadedPrivateKey` by value. Each move can leave the scalar in
an old stack slot that `Drop` never sees. `try_generate` moves it once as well. Every RSA key that is
returned from a parser does the same with its blinding seed.

Owner: the key types. Put one `Boxed<[u8; N]>`-like secret buffer that is filled in place into
`zeroize.rs`, and use it for all of these. The `Box` in TLS can then go.

## CON-013 - Which barrier protects a mask made from a secret?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`ct/barrier.rs` says that every scalar mask goes through the `asm!` barrier, except in the `const fn`s
of `bignum::montgomery`. That exception is wide in practice, because those kernels also run on secrets:

- `mont_final_sub` is the last step of every portable RSA multiplication and squaring
  (`mont_mul_kernel`, `mont_sqr_kernel`), and of `ifma::finish`.
- `MontModulus::mul_mod` computes `r·d` and `k⁻¹·(z + r·d)` for P-256 signatures.

All of these use `const_mask_from_bit`, which is `core::hint::black_box`. The same file calls that
"best-effort". The generic curve engine uses the strong barrier, so P-384 signatures are better
protected than P-256 signatures and RSA. `mont_sqr_kernel` is not even `const`. It only shares the final step.

There are three solutions in the scope to "one kernel, compile time and run time":

1. `bignum/montgomery.rs`: one kernel with the weak barrier.
2. `ec/weierstrass.rs`: a second CIOS loop with the strong one. Its comment, and its counterpart in
   `montgomery.rs`, say that sharing would lose the specialisation or the barrier.
3. `ec/p256_field.rs`: `mont_reduce_raw` is `const` and has no mask. `mont_reduce` and
   `mont_reduce_const` each add their own final step.

The third is right and general. Everything in `mont_mul_kernel` before `mont_final_sub` is free of
masks. Let the `const` part return `(t, ts)`, then finish with the strong barrier at run time and with
the plain one in constants. After that `const_mask_from_bit` is reachable from constants alone, and
the exception in `ct/barrier.rs` can be deleted.

The quick part for ECDSA: P-256 can take its order arithmetic from `Engine<P256Params, 4>::mul_mod_n`,
which exists and has the right barrier. `MontModulus` is then used only to make constants.

## CON-014 - Is `x(R) ≡ r (mod n)`?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- `ec/ecdsa.rs`, `CurveArith for P256`: converts to affine with a full inversion, then `reduce_once`
  and compares.
- `ec/weierstrass.rs::affine_x_eq_mod_n`: compares `c·Z = X` for `c = r` and `c = r + n`, without an
  inversion.
- `ec/ecdsa.rs::sign`: `reduce_once` on the affine x.

This is the accept or reject of every ECDSA verification, answered by two different methods. I found no input where they differ. They rest on the same unstated premise, `p < 2n`, which holds
for curves of cofactor one and is only in comments.

It also shows a missed gain: P-256, the common case, pays for an inversion that P-384 avoids.
`straus_vartime` even has the Jacobian result, for which the test is `c·Z² = X`.

Owner: one generic function over the field of STR-033.

## CON-015 - Is this SEC 1 point uncompressed?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- `ec/values.rs::Sec1Point::split`, the owner.
- `CurveId::uncompressed_point_len` and `is_uncompressed_point_encoding`, which TLS calls in turn
  before `from_sec1` (`tls:tls/crypto/kex/ecdhe.rs::agree`). The point is framed three times.
- `tls:x509/sct.rs`: `spki.key().first() == Some(&4)`, which parses the SPKI a second time to look at a
  raw byte.
- `ec/parameters.rs`: goes through `Sec1Point::split`. That is fine.

Owner: `EcPublicKey::from_uncompressed_sec1(curve, bytes) -> Result<_, PointError>` with
`PointError::{Length, Form, NotOnCurve}`. TLS then maps three variants to three `KeyShareRule`s and
the two framing helpers need not be public. For SCT keys, an SPKI reader that returns the form it saw
(or "is this the canonical encoding": `key.to_spki_der() == spki_der`) removes the magic 4.

## CON-016 - How many primes may an RSA key have?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- `rsa/codec.rs::from_pkcs1_der_with_policy` checks twice: `policy.max_primes < 2` before anything is
  read, and `other_primes.len() + 2 >= policy.max_primes` in the loop.
- `rsa/key.rs::from_crt_components` checks `2 + others.len() > max_primes`.
- `RsaPrivateKey::assemble`, which says "every private key is made here", does **not** check it.

They agree. A third importer that goes straight to `assemble` would skip the limit silently. The
early checks bound work and should stay, but as calls to one `RsaPolicy::check_prime_count(observed)`,
with `assemble` as the chokepoint. For that `CheckedPublicParts` has to keep the policy it was
checked under, or become a `CheckedParts` that includes the factors.

## CON-017 - Do supplied CRT values have to be right?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- `from_pkcs1_der_with_policy` reads `dP`, `dQ`, `qInv`, `dᵢ` and `tᵢ`, bounds their length and
  ignores them.
- `from_crt_components` refuses the key if one of them is wrong.

So the same key material is a good key in a PEM file and `InvalidKey` as components. Neither is
unsafe, since the values are always recomputed. It is still one question with two answers, and a file
with a corrupted `qInv` loads without a word. Pick one. I would check in both, since a wrong value
means that the file is damaged and the comparison costs nothing beside the inversion that is done
anyway. If compatibility argues against it, report it as an observation of the reader.

`from_crt_components` and its four public structs have no caller in this workspace outside tests.

## CON-018 - Is this public exponent within the size limit?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`check_public_sizes` refuses more than `max_exponent_bits` with `Error::ExponentBits`.
`public_exponent_shape` then asks the same with `(2..=policy.max_exponent_bits)` and would answer
`Error::Exponent`. In production both run in this order inside `validate_public_params`, so the upper
end of the second is dead. It is alive for the test fixture `keygen_exponent_ok`, which is the only
reason the function takes a policy. Drop the upper bound from the shape.

## CON-019 - Did the private operation give the right result?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`rsa/private_op.rs` has the condition `m < n` and `m^e = c` twice: in `check` (key generation) and in
the closure `verified` of `raw_private_checked`. Each also reports `RsaFault` itself. If one is
strengthened, the other is not. Owner: a method on `RsaPublicKey`, `is_root(&self, m, c) -> bool`.

One level up, whether a signature is checked before it leaves is decided at five places:

- RSA: always, in `raw_private_checked`.
- RSA in TLS: a second time, on the whole encoded signature (`tls:tls/crypto/sign.rs`).
- RSA in certificates: not a second time (`tls:x509/signer.rs`).
- ECDSA: never, with the reason in a comment in `ec/key.rs`.
- ML-DSA: never, with a sentence on `try_sign`.

The code says that this is deliberate. It is still spread over five files, and the TLS and the X.509
paths already differ for the same key. The consequences differ too: a fault in deterministic ECDSA
can cost the key, which `sign_prehash` says itself. Owner: one signing entry over
`keys::SigningKeyRef` with an explicit `SelfCheck` policy that both callers name.

## CON-020 - What is the PSS profile of TLS and X.509?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

"MGF1 over the same digest, a salt as long as the digest" is `rsa::DigestPss<D>::SPEC`. It is used by
`jose.rs`, `tls:x509/signer.rs` and, through `parameters()`, by `keys::PssParams::for_hash`. It is
built again by hand in:

- `tls:tls/crypto/sign.rs::sign_rsa`: `PssSpec::<Mgf1Scheme<D>>::new(PssSalt::Digest)`,
- `tls:signature_registry/mod.rs::rsa_fits`: `PssSalt::Digest` for handshakes, with the scheme chosen
  separately.

They agree. Use `DigestPss::<D>::SPEC` in both. `rsa_fits` could then ask `SPEC.fits(key)` for a
handshake.

## CON-021 - What does verification say when the modulus has no room for the encoding?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

- PKCS#1 v1.5: `verify_pkcs1v15` performs the public operation, and then `pkcs1_encode` returns
  `Error::Pkcs1Capacity`.
- PSS: `PssSpec::check` returns `Error::Verification`.

These disagree today. `tls:tls/pki/rule.rs` carries the difference to diagnostics (`EncodingCapacity`
against `Verification`). The documentation mentions `Pkcs1Capacity` for signing only. A verifier should
answer `Verification` in both cases, or both should say that the key is too small and do so before the
exponentiation.

Likewise a curve mismatch is `Verification` in `EcPublicKey::verify_prehash` and `CurveMismatch` in
`diffie_hellman`.

## CON-022 - What is it called when a bounded search runs out?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

| Search | Outcome |
|---|---|
| EC scalar generation (`ec/values.rs`) | `RngError::RetryLimitExceeded` |
| Miller-Rabin base (`rsa/keygen.rs`) | `rsa::Error::Search(Witness)` |
| Prime, pair, blinder | `rsa::Error::Search(..)` |
| ML-DSA candidate, challenge | `mldsa::Error::Search(..)` |
| RFC 6979 nonce (`rng/hmac_drbg.rs::rfc6979`) | no limit of its own; ends at the reseed interval |

The first two start from the same `DrawError::Exhausted` of the same sampler and end in different
places. The drift is visible one crate up: `tls:x509/signer.rs` documents that if "a key of any kind
exhausts its retries, it is `Error::Entropy`". For RSA, `From<rsa::Error>` in `tls:x509/mod.rs` turns
only `Entropy` into that, so `Search` becomes `Error::Rsa`. For ML-DSA it becomes `Error::MlDsa`. The
sentence is true for ECDSA only. **This is a documentation bug today.**

`rsa::Search` and `mldsa::Search` are two public enums of the same name.

The RFC 6979 loop is worth its own bound. `ecdsa::sign` says that `r` and `s` can be refused when "the
computation went wrong. Then another nonce is tried, too". If that fault is permanent, signing does
not return for a very long time.

Owner: `rng`, with one `Exhausted` that says which search it was.

## CON-023 - How is ML-KEM key generation randomness drawn?

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

`KeySeeds::reserve` fills both seeds with one request, for TLS. `KeySeeds::try_generate` makes two.
Both are correct, and their documentation says that they differ. The result is that the number of draws
of "generate an ML-KEM key" depends on the entry point. Keep one.

## CON-024 - Can this key have made this signature, and which schemes can it sign with?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

| Site | How it answers |
|---|---|
| `signature_registry/algorithm.rs::Operation::fits` | the policy's view, by use |
| `algorithm.rs::operation` | the ECDSA any-curve half of it |
| `resolve.rs::resolve` (the `known` match) | ML-DSA, PSS restriction, SHAKE |
| `rsa.rs::rsa_key` with three closures, `ec.rs::ecdsa_key`, `mldsa.rs::verify` | again, before the arithmetic |
| `mod.rs::check_verified_link` | with an extra rule for PSS keys |
| `jose.rs::Ps256Verifier::new` | by hand, for one algorithm |
| `tls/crypto/sign.rs::SigningKey::{preferences, sign}` | from the private key, then wraps the public key in whichever form will pass |
| `tls/crypto/sign.rs::leaf_permits` with `LeafRsaForm` | `cfg(test)`, a full second copy |

They disagree today:

- `PssPss*` under an `rsaEncryption` key: `fits` says no, `AlgorithmId::verify` says yes. The difference is
  documented on both sides and means that the public `verify` accepts what TLS forbids, with the caller
  responsible for asking the policy as well.
- A wrong kind is `None` or `Some` in `resolve` (BUG-007).
- SHAKE under an unrestricted PSS key: yes in `check_chain_signature`, no in `check_verified_link`. This one
  is on purpose (the platform gave no evidence of what it checked) and should remain, expressed as an extra
  condition on one answer.

`leaf_permits` is the clearest case of copies kept in step by tests. Shipping code never calls it: engine
fixtures built by `EngineIdentity::from_key` do, so those tests exercise a selection rule that production
does not have. Production goes through `Identity::schemes` and `SignaturePolicy::permits`. Delete
`LeafRsaForm`, `leaf_rsa_form`, `leaf_permits`, `SigningKey::{schemes, negotiate, leaf_form}` and have
the fixtures make an `AnyPublicKey` for the leaf.

Owner: `SignatureAlgorithm::with_key` (STR-042).

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

Production goes through `Identity::schemes`: preferences of the key, then `find_by_tls_scheme` and
`SignaturePolicy::permits` with the real leaf key. The engine tests go through `EngineIdentity::from_key`
(`opts.rs`), which uses a second implementation that exists only under `cfg(test)` in `crypto/sign.rs`:
`LeafRsaForm`, `leaf_rsa_form`, `leaf_permits`, `SigningKey::leaf_form`, `SigningKey::schemes`,
`SigningKey::negotiate`. It answers a security question by its own rules, asks no policy, and has
special cases for leaves that do not parse. The engine tests of `rsa_pss_pss_*`, of PKCS#1 fallback and
of mTLS therefore exercise a decision that is not shipped. Build engine fixtures from `Identity` and a
policy and delete the copy.

## CON-025 - What does a signature algorithm look like in DER?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- Writing: `SignatureAlgId::algorithm_identifier` (`x509/signer.rs`): `NULL` for PKCS#1, parameters for PSS,
  nothing otherwise.
- Reading: `SignatureAlgorithmIdentifier::read` (`x509/sigalg.rs`), which decides by the *arc* of the OID.
- OID of an algorithm: `AlgorithmId::x509_oid`, with `pkcs1_oid` and `ecdsa_oid` shared, and PSS and ML-DSA spelled
  separately in `signer.rs`.
- `x509/sct.rs::verify_signature` maps `[4, 1]` and `[4, 3]` to OIDs by hand. Those are the code points `0x0401`
  and `0x0403`, which `find_by_tls_scheme(TLSv1_2, ..)` already knows.

For *keys* this was solved: `keys/identifier.rs` says "Each codec owns both directions of its parameter
grammar", and has a compile-time check against duplicates. Signatures should use the same construction. A
new algorithm now needs `registry!`, `x509_oid`, `signer.rs`, `sigalg.rs`, `scheme.rs` and `verify`. The compiler
asks for most of them, but not for the parameter rule in `sigalg.rs`, which falls to the `else` branch.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `SignatureAlgId::algorithm_identifier` in `signer.rs` decides NULL, absent or parameters for writing.
- `SignatureAlgorithmIdentifier::read` in `sigalg.rs` decides it for reading, by the arc of the OID.
- `AlgorithmId::x509_oid` in `signature_registry/algorithm.rs` has the OIDs.
- `Sct::verify_signature` has its own table from TLS code points to OIDs: `[4, 1]` and `[4, 3]`. These are the TLS 1.2
  `SignatureScheme` values `0x0401` and `0x0403`, whose meaning `signature_registry/scheme.rs` calls itself "the one
  place" for. `CtScheme([u8; 2])` is a `SignatureScheme` by another name.

There are five types for a signature algorithm: `SignatureAlgId`, `AlgorithmId`, `Operation`,
`SignatureAlgorithmIdentifier` and `SignatureParams`. `SignatureParams` is `Option<PssParams>` and adds nothing;
`params()` and `pss_params()` return the same thing. `SignatureAlgId` is the set of algorithms that can be written, and
should be derived from a registry row that also says what the parameters are.

## CON-026 - Which signature algorithms exist in TLS 1.2?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- `scheme.rs::scheme`: `Defined::Tls13` for ML-DSA. The module calls itself the one place.
- `tls/identity.rs::chain_member_in_tls12`: excludes ML-DSA by `ParameterSet::from_oid`, for keys and signatures.
- `tls/crypto/sign.rs::supports_signing_version`: by variant of `SigningKey`.
- `tls/crypto/suite.rs::SigKind::of`: `None` for ML-DSA.
- `scheme.rs::tls12_names`: special case for `Pkcs1Sha1`, for which `scheme()` says there is no scheme.

The last one contradicts the "one place" directly: `RSA_PKCS1_SHA1` *is* the TLS 1.2 name of that algorithm,
only not one that is offered. Whether a scheme exists and whether it may be offered are two facts, and `Scheme`
should have both. A second post-quantum algorithm would have to be remembered in `chain_member_in_tls12`, and
nothing would ask for it. It can be derived: a chain member is excluded if its known algorithm has no scheme
for `(TLSv1_2, Chain)`, with SHAKE decided on explicitly.

## CON-027 - Which digest does this key sign with?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`CurveId::natural_hash` owns it for ECDSA, and `preferences`, `scheme()`, `CertSigner::algorithm` and
`sign_natural` ask it. But the choice of algorithm and the signature are two separate calls each time:
`CertSigner::algorithm` says `Ecdsa(natural_hash())` and `sign_with_rng` calls `sign_natural`, and a test
(`ecdsa_signing_and_identifier_agree_on_every_curve`) holds them together. `sign(algorithm, ..)` that
takes the algorithm leaves nothing to agree on, and fixes BUG-008. `devtools/bench/src/pki/load.rs` has written the
curve table out again.

## CON-028 - Which RSA key is worth reading, before anybody has judged it?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

"Parse under `RsaPolicy::LEGACY`, then ask the policy" is stated or repeated in
`SignaturePolicy::key_from_spki` ("the one way a key this policy will judge is read"),
`x509/cert/parse/checked.rs::read_subject_key`, `Certificate::subject_public_key_matches`,
`Identity::with_signer` and the test copy in `sign.rs`. `Certificate::subject_public_key` uses `DEFAULT` instead,
which `Identity::checked` notices: "The two readers differ over the size of RSA keys". The rule exists because
the default parser has an opinion on strength. Remove that opinion (STR-028) and there is one parser and no rule.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Certificate::subject_public_key` and `CertificationRequest::public_key` use `RsaPolicy::DEFAULT` (1024 bits and up).
`CertFields::subject_key`, issuance, `subject_public_key_matches` and `SignaturePolicy::key_from_spki` use `LEGACY` (256
and up). `CtLog` has its own floor of 2048, and `DEFAULT_MIN_RSA_BITS` in `x509/limits.rs` is another 2048.

They disagree, and the code knows: `Identity::checked` says "The two readers differ over the size of RSA keys, which is
no matter here". `parse_der` accepts a certificate whose `subject_public_key()` then fails. `SignaturePolicy` documents
the better rule: parse structurally, then let one owner admit the key. Reading should always be structural, and
`subject_public_key` infallible on a parsed certificate.

## CON-029 - How is a private key file classified?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`PrivateKeyReadOptions::read_pem` and `Ps256Signer::from_pem` each match on `PrivateFormat`. The second has no size
budget, does not compare the label with the body (`PemLabelMismatch`), and says `Der(UnexpectedTag)` for an
encrypted key under the wrong label. It should be `PrivateKeyReadOptions::new().expected(Rsa)` and
`Ps256Signer::new`. The options, `KeyOrigin` and `LoadedPrivateKey` are used by nobody outside `keys/`: `read_der`,
`read_pem`, `authenticated`, `expected` and `byte_limits` have no caller in the workspace apart from tests and
fuzzers. `straumr-server::Identity::from_pem` and `from_der` could take the options and would get
encrypted keys for free. Today they answer `PasswordRequired`, and there is no way to give one.

## CON-030 - Which blocks of a PEM bundle count?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- `roots.rs::Certificates`: the family `is_certificate`, numbered among themselves.
- `straumr-server/src/tls.rs::Identity::from_pem`: the same filter and numbering, written again.
- `tls/pki/crls.rs::add_all_pem`: `label().is_some() && known() != X509Crl`, numbered among *all* blocks. Every
  damaged boundary counts, also one of a private key.

`SkippedPem.index` and the index in `PemCrls.skipped` therefore mean different things. `PemBlock` has the notion
(`Family`), private, with two members. Add the CRL family and give `der::pem` one
`blocks_of(text, family) -> impl Iterator<Item = (Index, Result<..>)>`.

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

Three loops: `RootCertStore::add_all_pem` and `file::decode`, both over `Certificates`, and
`CrlStore::add_all_pem` over `pem_blocks`. The numbers in the reports mean different things:

- `SkippedPem::index` and `Skipped::index` count *certificate blocks*.
- `PemCrls::skipped` counts *all blocks in the input*.

In a file with a certificate, a CRL and a broken CRL, "2" is the right number for the CRL store, and the same file
read for roots numbers differently. Blocks whose label cannot be read are an entry of the report for CRLs, and for
roots only the reason of a text with no certificate at all.

*Owner:* one iterator in `straumr-crypto`'s `der` (or `x509`), generic over the wanted label, that yields a typed
`BlockIndex`, with one report type.

## CON-031 - Where are the bounds of PBES2 for writer and reader defined?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`Pbes2Limits::DEFAULT` and `WRITE` each spell `10_000_000` and `8`. The doc promises that the writer writes nothing
the reader refuses. Tests check it at the corners, and one also searches the text of `docs/tls-trust.md`. Define
`WRITE` as `Self { min_iterations: MIN_ITERATIONS, ..Self::DEFAULT }` and the promise needs no test.

## CON-032 - Are two public keys the same key?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

**"Same key" has two answers, and the one for distrust is the weaker.** `x509/cert/parse.rs::certifies`
says that an RSA key as `rsaEncryption` and as `id-RSASSA-PSS` is one key. `RootCertStore::check_distrust_spki`
compares exact SPKI bytes for RSA, so distrusting a compromised RSA key by its `rsaEncryption` pin
does not cover a certificate for the same modulus as `id-RSASSA-PSS`. For EC the code goes out of its
way to cover both point encodings. This is documented behaviour, but it is the case where the caller means
the key. See STR-052.

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

**Whether two public keys are the same** is answered in `tls:x509/cert/parse.rs::certifies` and in
tests by comparing DER encodings, because `RsaPublicKey`, `EcPublicKey` and `AnyPublicKey` have no
`PartialEq`, while `X25519PublicKey`, `mldsa::PublicKey` and the ML-KEM keys do. Equality of values
belongs on the types. The question whether a PSS restriction counts should stay where it is.

## CON-033 - What does a signature check cost, for certificates and for CRLs?

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

**What costs a signature check is decided differently for certificates and CRLs.** `Work::signature`
(`pki/search.rs`) charges the budget before the policy is asked, so a refused or mismatched edge costs one.
`SignatureWork::check_crl` takes an `AdmittedCrl` and charges only for real work. It fails closed, but
`Limit` has the highest severity, so free refusals can mask the real reason. `Admitted` is the type that
makes the CRL order right, and `verify_cert_against_issuer` hides it inside.

## CON-034 - "Can this crate act on this certificate extension?"

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

| Site | Its answer |
|---|---|
| `Contents::extension` in `x509/cert/parse/checked.rs` | `Processing::Understood` or `Unsupported` for each `Kind` |
| `CaRole::recognizes_critical` in `tls/pki/profile.rs` | a table of role by `Kind` |
| `codec` constants in `x509/cert/parse.rs` | which kinds have a decoder |
| `Certificate::name_constraints` and its siblings | which kinds can be asked for |
| `check_leaf_profile` in `tls/pki/verify.rs` | which are for CAs only |

A critical extension passes only if the first two agree. `SubjectKey`, `AuthorityKey`, `DistributionPoints`, `Sct`
and `Poison` are listed as unsupported in both. Teaching the crate one of them means finding both, and forgetting one
fails closed but silently. They agree today. The test `critical_certificate_extensions_by_role` in `x509/mod.rs`
is a third copy of the table.

Owner: one row per `Kind`, with the decoder, the roles in which it can be processed, and the criticality that the RFC
fixes, for the writer. `CriticalExtension` should carry the `Kind` and not the OID. `Processing` is then only what it is
needed for: something inside a known extension that we do not know.

## CON-035 - What must hold of a certificate from a peer, whoever judges its path?

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `decode_peer` in `tls/pki/verify.rs`: strict decoding, then `forbidden_for`.
- `Verifier::candidate` in `tls/pki/search.rs`: that, then serial, distrust, key policy, critical extensions, validity.
- `authenticate` and `check_responder` in `x509/ocsp/verify.rs`: strict decoding, `forbidden_for`, issuer, usage, CA
  status, purpose, critical extensions, validity. No serial. Distrust is added by `check_staple`.
- `platform_leaf`: `decode_peer`, critical extensions, profile, name. No serial.
- `TrustAnchor::new` in `store.rs`: `forbidden_for`, critical extensions.
- `Identity::checked` in `tls/identity.rs`: `forbidden_for`.

They disagree on the serial number (1.6 of the `tls-x509` report). `forbidden_for` is called at five places, with four different errors for the
same broken rule: `CertificateReason::ForbiddenKeyUsage`, `StoreError::ForbiddenKeyUsage`,
`OcspCheckError::ResponderKeyUsage` (twice) and `Error::Malformed(Fault::MlDsaKeyUsage)`. The place where it is most
missed is issuance.

Owner: `ParsedCert`. A key and its declared usage belong together, so that constructor is where the pair is judged.
Then no `ParsedCert` with a forbidden usage exists. Serial and validity go into one `PeerCertificate::admit(role, now)`
in `tls/pki`.

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

The header of `verify.rs` says `check_leaf_profile` is that. It is one part of the answer. The whole answer is
assembled three times:

| Check | Built-in: `candidate` + `check_leaf_profile` | Platform: `platform_leaf` | Unchecked and platform: `leaf_key` in `evaluate.rs` |
|---|---|---|---|
| decode, key usage forbidden for the key | yes | yes | yes |
| key admitted for `Use::Handshake` | yes | no (`leaf_key` does it) | yes |
| critical extensions, profile | yes | yes | no |
| **serial number positive** | **yes** | **no** | no |
| distrust list, validity | yes | the platform's | no |
| CA only as exact anchor | `start` | inline | no |
| name | after the path | before the path | no |

They already differ: a leaf with serial number zero is `InvalidSerial` in the built-in verification. On a path that
the machine trusts by itself nothing here refuses it. On a path to a *supplied* root on the same machine it is
refused again, since `verify_chosen` goes through `candidate`.

`platform_and_builtin_leaf_profiles_agree` in `verify/tests.rs` is a test that holds the copies in step. It covers
the profile and not the serial number, so it does not show the difference.

The leaf is also strictly decoded twice before the platform is asked (`leaf_key`, `platform_leaf`), and a third time
after it: in `verify_chosen` if it accepted for a supplied root, or in `Platform::explained` if it knows no issuer.

*Owner.* A `JudgedLeaf<'a>` made in one constructor in `pki`, with a parameter for what somebody else decides
(validity, distrust), used by the search, by `verify_chosen` and by the platform adapters. Whether serial zero
counts on a machine path is then a visible choice.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

**A delegated OCSP responder may have serial number zero.** `Verifier::candidate` (`tls/pki/search.rs`) refuses
zero for "peer certificates". The responder certificate also comes from the peer, and `authenticate`
(`x509/ocsp/verify.rs`) does not ask. `platform_leaf` (`tls/pki/verify.rs`) does not either. See this entry.

## CON-036 - "Which kinds of key does the usage rule of RFC 9881 apply to?"

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`KeyUsage::forbidden_for` (by a `match` on the key), `needs_usage` in `x509/ocsp/verify.rs` (another `match`), and the
`match` in `Identity::checked`. Same answer today, and a new signature algorithm with such a rule has to be added three
times. The compiler asks for an arm in each, but not for the same answer. One `usage_rules(key)` should give the
forbidden bits and whether the usage has to be readable.

## CON-037 - "What is the number in this INTEGER?"

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `SerialNumber::from_magnitude` uses `der::integer_magnitude`, which strips all zeros.
- `Entry::read` in `crl.rs` uses `SerialNumber::without_sign_pad`, which strips one.
- `Tbs::serial` uses `without_sign_pad` for the length check and `from_magnitude` for the value.
- `read_number` in `crl.rs` leaves it to `CrlNumber::from_magnitude`.

`contains_serial` looks up the first form in an index of the second. They agree because the DER reader allows at most one
pad, as the comment in `Entry::read` says. If they drift, a revoked certificate is reported as not revoked. That is the
worst consequence of any duplicate I found here, for the smallest amount of code. Owner: `UnsignedInteger` in
`straumr-crypto/src/der`, which already exists and should give the magnitude itself.

A CRL is searched by comparing raw magnitudes. The magnitude comes from different functions on the two sides (see
this entry). A `Magnitude<'a>` that only the INTEGER reader can mint, and that `SerialNumber`, `SortedSerial` and
`CrlNumber` all hold, makes the sides comparable by type.

## CON-038 - "Do two names mean the same?"

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

Three relations exist, and each site picks one by calling a function on bytes:

- Same encoding: `same_name` in `cert/parse.rs`, `==` on `Name`, `check_responder`, the search, `shown.rs`.
- Same by RFC 5280 section 7.1: `name_key` in `tls/pki/name_constraints.rs`, used by `CrlStore`.
- Prefix, with a direction in which to fail: `in_directory` in the same file.

The choice of relation is right in each case and explained there. What is misplaced is the owner. String preparation,
`dn_rdns`, `name_key` and `rdn_matches` are properties of an X.500 name, and `ValueKind` in `x509/name.rs` even defines
what can be read by what can be compared ("a value is read only if it is known when two are equal"). The two files have
to agree on that and nothing says so to the compiler. See this entry.

From `tls/pki/name_constraints.rs` (710 lines) to `x509/name/`: `normalize_dir_string`, `fold_case`, `dn_rdns`,
`name_key`, `rdn_matches`, as `CanonicalName` with `of(&NameRef)`, `==`, and `is_within(base) -> Yes | No | Unknown`.
Whether `Unknown` admits or refuses stays with the constraints. `CrlStore` keys its index with it and no longer imports
from the constraints module.

This also closes the reason for exporting `walk_attributes`, `EMPTY_NAME`, `NameValue::decode` and `NameField` from
`x509`. `dn_rdns` reads SETs without asking for DER order and can return `None` for bytes that are no name. Every name
that production code passes to it has already been read strictly, so that leniency serves only tests, and with
`NameRef` the outer `Option` goes away.

Likewise `dns_san_name`, which `cn_is_plausible_dns_name` borrows, belongs with the host names in `ident.rs`.

## CON-039 - "Do the inner and the outer algorithm agree?"

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Frame::read_tbs` and `Fields::keep` (certificates, `Fault::SignatureAlgorithms`), `Frame::read` in `crl.rs`
(`CrlError::AlgorithmMismatch`), `Parts::algorithm` in `partial.rs` (`None`, and then reported as an unsupported
algorithm). The last compares encoded bytes and the others the parsed identifier, which is the same under strict DER.
The rule belongs into `Envelope`: `signed_with_inner(inner) -> Result<Signed>`, for the structures that have an inner one.

## CON-040 - "Is this signature too weak?"

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`uses_broken_hash` in `sigalg.rs` is a list of arcs. `SignaturePolicy` has `Pkcs1Sha1` as an operation that a caller can
permit. `Identity::checked` uses the first and does not ask the policy, so an endpoint whose policy permits SHA-1 cannot
present a chain that it would accept from a peer. The documentation of `Identity` says that it "is held to what the
policy permits the *peer*". Possibly wanted, but then the exception should be stated there.

## CON-041 - Is now inside this window, and may undated evidence vouch?

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`Window::contains` was made for this. `Validity::check`, `Validity::is_ordered` and the second half of `check_current`
(which works out again why the window did not hold) do it by hand. `Time::current_through` uses it. The ends differ on
purpose: a certificate and a CRL are good through their last second, an OCSP response is not. That difference is only
visible in the bodies. `Window::check -> Result<(), Early | Late>` with constructors named after the document would show
it. Also, `check_current` and `Sct::verify` refuse dates before 1970 because they want unsigned seconds, while `Time` is
signed so that such dates work.

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

| | CRL (`check_revocation`) | OCSP (`check_current` in `x509/ocsp/verify.rs`) |
|---|---|---|
| at exactly `nextUpdate` | current (`Time::current_through`, inclusive) | stale (`Bound::Excluded`) |
| without `nextUpdate` | revokes, never vouches | vouches for 24 hours |

Both are documented, each in its own file. Nothing puts them side by side, and the difference at the last second is
not explained. `Window` (`x509/time.rs`) is the shared mechanism, and the policy should be next to it: one
`EvidenceWindow` with a rule for undated evidence per kind.

The question is asked a third time for the server's own configuration (`StapledCrl::is_dated` in
`ServerIdentity::stapled_crl`).

## CON-042 - The vocabulary of X.509 faults is written several times

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

A rule is a variant and a sentence in `x509/fault.rs`, a name in the projection of `tls/pki/rule.rs`, and a variant with
a string in `straumr-diagnostics/src/certificate.rs`. The matches are exhaustive, so a missing rule does not compile.
But about a hundred names are kept by hand, and the strings are typed twice in the last file. The model in
`straumr-diagnostics` exists so that crate need not know X.509. A stable `code() -> &'static str` generated by
`described!` and passed through would do the same without a second enum.

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`pki/rule.rs` translates every variant of `x509::Fault`, `Error` and the crypto errors to a parallel set of enums
in `straumr-diagnostics` (`certificate.rs`), and `CertificateReason::diagnostic` does the same to
`CertificateRejection`. The matches are exhaustive for our own types, so drift is caught there. The crypto families
end in `_ => Other`, so a new variant there silently loses its name.

The cost is that each new fault is written three times, and that the copy is *coarser* in places where it matters
(BUG-022, CON-048). Alternatives: move the closed vocabulary down so that both crates use the same enums, or let the event
carry a small trait object or `&'static str` pair (`field`, `rule`), which is what `names()` finally yields.

## CON-043 - "What is this server to be judged as, and can it be judged at all?"

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

The facts are: role, name, whether the name counts, time. They leave the engine as `PeerRole::Server(ServerEvidence
{ name: Option, check, verification, stapled, time: Option })` and are unwrapped by:

| Site | Name missing | Time missing | Not a server |
|---|---|---|---|
| `Connection::client` (`tls/connection/mod.rs`) | `MissingServerName` | - | - |
| `server_verdict` (`tls/conn/peer/evaluate.rs`) | `MissingServerName` | `NoVerificationTime` | - |
| `PeerCertificates::verify_with` (`tls/config/evidence.rs`) | same | same | branches |
| `Platform::verify`, `Opaque` arm (`tls/trust.rs`) | same, then wrapped | not looked at | `InappropriateState` |
| `Server::of` (`system/machine.rs`) | same, then wrapped | same, then wrapped | `InappropriateState` |

They disagree in what a caller sees. Without a clock, the built-in verification fails with
`Error::NoVerificationTime`. Under `SystemTrust` on Windows and macOS the same configuration fault goes through
`From<Error> for VerifierError` and arrives as `Error::VerifierUnavailable` with the real error as its source.
So the same program matches different variants on Linux and on Windows. The test
`without_a_clock_no_certificate_is_blamed` fixes that behaviour for verifiers of the caller's, where it is
reasonable. For the system's own verifier it is an accident of using the same trait.

*Cause.* `VerificationPlan` (`trust.rs`) is a proper enum, and `server_verdict` never matches it. It asks
`roots()`, `verifier()`, `names()` and `established()`, which flatten it to options. The crate's own platform
adapter (`struct Platform`) then has to implement the public `CertificateVerifier` trait and recover the facts
from `PeerCertificates`.

*Owner.* One `match` in `server_verdict`:

```rust
match &common.verification {
    Builtin { rules, name, extra } => ..,
    System  { machine, rules, name } => ..,   // no trait, no Option
    Opaque  { verifier, name } => ..,
    Unchecked { extra } => ..,
}
```

over a `ServerQuestion { entries, name: NameRule, time: &Time, judgement }` made once. With
`NameRule { Match(&ReferenceName), Exempt(&ReferenceName) }`, the pair (`name`, `NameCheck`) and
`ServerIdentityCheck` (which spells "no name" both as `PathOnly` and as `Named(_, Exempt)`) go away. So does the
unused `_issuers` parameter of `VerificationPlan::compile`. `ServerAuth` and `VerificationPlan` have the same
three cases, each with its own `roots()` and names accessor. After this only one is needed, plus the compiled rules.

## CON-044 - "Does this link between two certificates count?"

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

Two answers in `signature_registry/mod.rs`: `check_chain_signature` for links that we verify, and
`check_verified_link` for links that a platform verified. A test in `system/path.rs`
(`shake_signatures_count_under_a_plain_rsa_key_alone`) asserts that they *disagree* about SHAKE signatures under a
PSS-only key.

The outcome is translated to a reason twice as well: in `Verifier::check_edge` (`search.rs`) and in
`refused_signature` (`system/path.rs`). These differ in whom they blame:

- `check_edge` lays `DisallowedKey` to the *issuer*.
- `refused_path` hands every reason from `refused_signature` to the *child* (`about(server, reason, der)`).

I see no way to reach this today: it takes an admitted key whose modulus has no room for the signature, and a
platform verifier requires the public profile with its 2048 bits. Only that distant condition keeps the two in step.
A difference that can be reached: an issuer key that cannot be parsed is `Malformed` or `RejectedIssuerCandidate`
in one and `DisallowedKey` in the other. The documentation of `CertificateReason::DisallowedKey` admits that.

*Proposal.* On a machine path, verify the links. All certificates are there, their number is bounded, and
`verify_chosen` already does it for supplied roots. A link we cannot verify is refused today anyway, as
`UnsupportedAlgorithm`. Then `check_verified_link` and `refused_signature` go, and one function answers
"admit and verify this edge" with the position included. If the cost is not wanted, make "can this key make this
signature" a step of its own that both callers share.

## CON-045 - "May an issuer have a P-256 key?"

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`SignaturePolicy` and `IssuerPolicy` both answer it, so they have to be reconciled. `IssuerPolicy::resolve` does
that, and is called from `Requested::resolved_issuers`, `CertificatePolicy::with_signature_policy`,
`with_issuer_policy`, in an `assert!` in `CertificatePolicy::configured`, and in an `assert!` in
`Trust::resolved`. The last runs in **every handshake**. `lib.rs` denies `clippy::panic`, `unwrap` and `expect` in
`tls` so that nothing panics there, and a plain `assert!` passes that lint.

The rule itself is a three-variant enum that is asked through six predicates: `below`, `needs_exception`,
`restricts`, `refuses_p256_always`, `permits_p256_below`, `BoundIssuers::refuses`. `search_anchors` also reads the
field `unrestricted`. `plan.rs` and `config.rs` use two more of them.

*Owner.* A `ChainRules { signatures, issuers }` whose constructor resolves the pair, once. `EngineCommon`,
`CertificatePolicy`, `Trust`, `Verifier`, `VerificationPlan` and `Machine::verify` carry that one value in place of
two that have to agree. Both asserts vanish. The issuer rule becomes `rules.issuer(anchor) -> IssuerRule` with one
method.

## CON-046 - "Is this certificate one of ours, exactly?"

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

"The leaf is the pinned anchor" is computed as:

- a closure `exact` in `search_anchors` (`child.id == leaf.id` and equal fingerprints),
- again in `try_anchor`,
- `path.len() == 1` in `verify_chosen`,
- `Machine::is_extra_leaf` (digest map, then DER),
- `report.length == 1` in `windows::decision::verdict`,
- `extra.der == leaf` in `macos::decision::anchors`.

"The path ends at this extra root" is a DER comparison in both `decision.rs` files and a digest comparison in
`Presentation::supplied`.

They agree, since each works on the same bytes. The owner should be an `Extras` collection in `system/extra.rs`
that has the list and its digest index (now a parallel `BTreeMap` in `Machine`) and offers `exact(der)` and
`ending(path) -> Option<&Extra>`. For the search it is the `grant` of STR-067.

## CON-047 - "Is an unknown issuer really a self-signed server?"

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`CertificateReason::can_explain_as_self_signed` (severity below `SelfSigned`: unknown issuer, invalid signature,
exact anchor required, rejected candidate) with the check at the end of `search_anchors`, and
`issuer_unknown` + `Platform::explained` in `trust.rs`.

They differ in the reasons they start from, which is partly forced. A visible gap: on macOS `errSecNotTrusted`
without a readable exception record gives `Verifier { code: Some(..) }` with the alert `UnknownCa`. `issuer_unknown`
accepts only `Verifier { code: None }`, so a self-signed server is reported as an opaque code there and as
`SelfSigned` everywhere else.

*Owner:* a function in `pki` that takes the leaf and a "could not find an issuer" outcome, used by both.

## CON-048 - "How grave, whose fault, which alert, what name?" for a `CertificateReason`

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

Five exhaustive tables over the same 33 or so variants: `severity`, `concerns_one_certificate`, `Display`,
`diagnostic` (all `pki/error.rs`) and the alert (`tls/refusal.rs`), plus `source`. A sixth is in the limbo harness
(`is_no_answer`: is this a verdict on the certificate, or did the verifier give up?), and that one has a wildcard.

The compiler forces an answer in the five, so this is not a hidden drift. But the class of a reason
("no issuer", "rejected candidate", "path fault", "evidence", "revoked", "gave up") is the real decision, and it is
encoded as a `u8` whose order is compared. A `ReasonClass` enum with the order derived from it, and `gave_up()` as
public API, would carry most of the tables. Callers want the last one: "retry with a larger limit" and
"refused" are different actions.

The order is also decided separately in `system/path.rs`: revocation, then key, then signature, then P-256 issuer,
by control flow. And `StapleRejection` is a second, finer vocabulary for bad staples than the one the built-in
verification has: a stale response is `NotCurrent` when a machine path passes over it, and only `OcspCheck` when the
built-in verification *refuses the server* for it. The more serious event says less.

## CON-049 - "Is the pool of certificates within limits?"

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`Collection` is the shared meter, which is good. The loop around it is written in `check_chain_size`,
`Presentation::supplied`, `check_path_size` (`system/path.rs`), `Path::certificates` (Windows), `evaluated`
(macOS) and `CertificateList::decode`. Within one platform verification a path is metered when it is copied, again
in `MachinePath::new` or `supplied`, and for supplied roots again in `verify_chosen`.

These are re-checks of one answer and not a defect. They are there because the result is a `Vec<Vec<u8>>` that
forgets it was checked. Let `Collection` *build* the list (`push(der)` and `finish() -> BoundedPath`). The bindings
then return `BoundedPath`, and the later loops go.

## CON-050 - Where does the registry's part of a domain end, and who owns that?

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

With the `public-suffix` feature, `registry_suffix` answers for both users. Without it there are two answers: the
last label (`public_suffix.rs`), and "at least three labels" (`domains` in `crates/straumr-proxy/src/pac/wpad.rs`).

The proxy decides by its *own* feature flag (`cfg!(feature = "public-suffix")`). If another crate enables
`straumr-tls/public-suffix` and the proxy's flag is off, the list is compiled in and the proxy still uses the
heuristic. The two uses are security boundaries of the same kind.

*Owner:* `registry_suffix` should say how it knows (`Listed(&str)` or `Implicit(&str)`), and callers decide what an
implicit answer is worth. See also this entry.

`registry_suffix` is public API of `tls::pki::identity`, included with `#[path]` twice, and used by
`straumr-proxy` for WPAD. It takes a `DnsName` and knows nothing of TLS. It and `ident.rs` belong together, in a
small crate or in the `names` module of STR-062. The MPL-licensed table would then also be isolated in one place.

## CON-051 - What did our hello offer?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Advertisement` (`conn/hello.rs`) holds exactly what was sent. TLS 1.2 asks it. TLS 1.3 drops it after the ServerHello, keeps only the list of extension types (`Keyed.extensions`), and asks the configuration for the rest:

| Fact | TLS 1.2 client | TLS 1.3 client |
|---|---|---|
| signature schemes | `offer.schemes` | `config.plan.signature_schemes` |
| application protocols | `offer.alpn` | `common.alpn_protocols` |
| record size limit | `offer.limit` | `common.record_size_limit`, else `InternalFault::MissingRecordSizeLimit` |
| suites | `offer.suites()` | `offer.suites()` |
| groups | `offer.groups` | the keys in `Shares` |

They agree today because both come from one configuration. They already differ under test: `test_wire_record_limit` and `new_with_offer` change what is sent and not what is checked.

Owner: `Advertisement`, kept in `Keyed` until the handshake is over. `InternalFault::MissingRecordSizeLimit` then disappears. `ClientConfig12.plan` is also not needed by an engine that adopts a hello, which its comment admits.

## CON-052 - Did we offer TLS 1.2, and is that still open?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- `ClientConfig::offers_tls12`: `plan.versions != Tls13`
- `Mode::Modern { spanning }`, and `old` in `Proposal::encode`
- `on_server_hello` in `conn/client.rs`: **whether `extended_master_secret` was offered**. If that extension were ever dropped from the spanning hello, or added to the pure 1.3 one, version negotiation would change.
- `ConnectionCore.alerts == Unversioned`. `committed_to_tls13()` reads the alert policy as the version state, and `ClientSelector::feed` decides by it whether to keep bytes for replay.
- `Connection::client`, by matching `plan.versions` again

Owner: the client opening stage of STR-089. Until then, a `versions` field in `Advertisement`, and an explicit version state in the record layer from which the alert policy follows.

## CON-053 - What may come before and with the first ClientHello?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

A server reads it in one of three ways:

- `Opening::read` (`conn/opening.rs`), for a spanning server and for peeking
- `ConnectionCore` in `ReadEpoch::AwaitingHello`, for a server that speaks 1.3 alone
- `Records12` in `FirstFlight::Client`, for a server that speaks 1.2 alone

Each decides which content types may come, the bounds, empty fragments, interleaving, the form of an alert and the record version. They disagree:

- **An alert inside a fragmented ClientHello.** `Opening` and `ConnectionCore` refuse it as `HandshakeInterrupted`. `Records12` never checks for it, so a server for 1.2 alone reads the alert and may go on. The comment on `HandshakeReassembly::is_empty` says that no other content type may interleave, in either version. In `Records12` only a `ChangeCipherSpec` is held to that, also later in the connection. `what_is_no_hello_gets_one_alert` runs the case for 1.3 and for both, not for 1.2 alone.
- **An alert split over records, or two in one.** `Records12` accepts both. `Opening` wants exactly two bytes. An empty alert record is `EmptyAlert` in one and `AlertLength` in the other.
- **Too long a plaintext record.** `Opening` and `Records12` refuse it at its header. `ConnectionCore` uses `read_record` with the ciphertext bound and checks the plaintext bound only once the whole record is there.

The more lenient alert levels of a server for a single version are documented in `peek.rs`. The points above are not mentioned there.

Owner: `ServerOpening` for every server, see STR-089.

## CON-054 - Which message may come now?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Input::accept` (`conn/engine.rs`) is meant to be the one answer. The handlers answer again:

- `client12`, state `CertificateStatus`: `match message.kind()` with a fallback that builds the same `OutOfTurn(.., StatusOrKeyExchange)`. It cannot be reached.
- `on_certificate` in `client.rs` and `on_server_hello_done` in `client12.rs` test for `CERTIFICATE_REQUEST` again.
- `Due` lists almost the same variants as `Input`, matched by hand.

"Nothing may begin while a server waits for its own signature" is said in four places: `Input::ServerSignature` in `accept`, the `ServerState::Signature` arm of `on_message`, `Engine::inbound` together with `refuse_begun`, and the `debug_assert!` in `on_signature`.

After the handshake the rule is split over layers. `KeyUpdate` is taken out by its first byte in `ConnectionCore::next_message`, and the rest is in each `on_post_handshake`.

Owner: acceptance should return a typed message. A state that takes a Certificate or a request gets `enum { Certificate(..), Request(..) }`, decoded, and has nothing left to test. `Due` can be derived from that.

## CON-055 - May this extension be in this message, given what we asked for?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- `check_response` with the `places` table (`codec/primitives.rs`), for TLS 1.3
- the `readers!` enums `Encrypted` and `Staple`, which refuse what the first one let through if there is no reader for it
- a hand-written match in `on_server_hello` of `client12`, for TLS 1.2
- `check_request`, for requests and tickets
- `CertificateList::decode`, for the certificates of a client

Within the TLS 1.2 match, "was it offered" is asked in four ways: `offer.offered(..)` for SNI and status, `offer.alpn.names().is_empty()` for ALPN, `offer.limit` some lines later for the record limit, and not at all for `ec_point_formats` and `renegotiation_info`.

Owner: one row for each extension with its places in both versions, and typed extension blocks for each message, as `OfferedHello` is for the ClientHello. `EncryptedExtensions::read(body, &Advertisement)` would return `{ alpn, limit }` and settle place, offer, repetition and form together. A new extension then cannot be read somewhere without being checked.

## CON-056 - What must hold for every hello of a TLS 1.3 server?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`on_server_hello` and `on_hello_retry_request` in `conn/client.rs` each check the extensions, the echo of the session ID, that the suite was offered, that it is one of 1.3, and the selected version. The order differs: a ServerHello is asked for its version first, a retry last. So the same broken hello gets different errors and alerts. A test pins that ("is checked in another order"), which keeps the difference but gives no reason for it.

Owner: one `ServerHello13::check(&Advertisement, kind)` that returns the `Suite13`.

## CON-057 - Is the signature made here, or waited for?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- `Source13::of` (`policy.rs`), used by `PreparedSigner::reserve`, with a fallback if there is no capability for 1.3
- `SigningMode` in `PreparedSigner`, which mirrors `Source13`
- `on_client_hello` in `server.rs`: `matches!(config.identity.key(), SigningKey::External { .. })`
- the `External` arm of `SigningKey::sign`
- `supports_signing_version`, for TLS 1.2
- `on_server_hello_done` in `client12.rs`: `Ok(None)` becomes `InappropriateState`

Clients and servers also sign by different routes. A client reserves a seed and later builds a DRBG from it. A server has its RNG in the engine.

Owner: `EngineIdentity`. One operation for both roles, `sign(..) -> Signed | Waiting(Unsigned)`. For TLS 1.2 a capability that has no waiting case, held by `ServerConfig12` as a value and not as an `Option` that `signature_scheme` has to test.

The reserved seed is there so that a client needs no randomness after its first hello. That principle does not hold for a spanning client, as `Downgrade` keeps a `ConfigRng` and draws again when TLS 1.2 is chosen. Decide whether it is wanted. If not, client engines can own the RNG as servers do, and `PreparedSigner`, `SigningMode` and the DRBG go.

## CON-058 - Does TLS 1.2 have this group?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`NamedGroup::in_tls12` and `Curve::of(..).is_some()` are two matches on the same `Exchange`. `prove12` and `plan.rs` use the first. `Ephemerals::try_generate` and `ServerConfig12::key_exchange` use the second. If they drifted, `Ephemerals::choose` would fail with `InappropriateState`. `Group12` from STR-081 is the owner.

## CON-059 - Is the compatibility ChangeCipherSpec still due?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`ask_again` sends it if the session ID is not empty. `start_flight` sends it if there was no retry or the session ID is empty. The two conditions are complements that have to be kept in step. Let `ConnectionCore` remember that it was sent.

## CON-060 - May this side still send?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

"Nothing follows our `close_notify`" and the outcome of an alert are written three times:

- `ConnectionCore`: `send_alert`, `send_close_notify`, `send_application_data`, `request_key_update`, `receive_key_update`, `delivers`
- `Records12`: `emit_alert`, `send_alert`, `send_close_notify`, `send_application_data`
- `ServerSelector` (`connection/select.rs`): `abort`, `close_notify`, its own `sent_close_notify` and `alert_outcome`, and its own framing of a plaintext record with `encode_header`

`send_application_data` also decides twice whether a write fits. TLS 1.2 asks the queue before the key, TLS 1.3 the key before the queue. A caller gets the recoverable `OutputBufferFull` in one and `Limit(WriteKeyRecords)` in the other. Tests pin both orders.

Owner: a write side in `conn/records.rs` that holds the queue, the goodbye and the alert, and that both record layers and the opening use.

## CON-061 - What did the handshake settle, and where is it kept?

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Observations` says that no step reads it, "here to be told and for nothing else". But `Engine::step` builds the public `HandshakeInfo` from it on completion, with an error for each fact that might be missing. The scheme of the peer is copied into it at four sites, although `VerifiedServer` and `ClientIdentity` hold it as evidence.

Owner: `Established`. Its constructors get suite, group and evidence, all present. `Observations` stays for what is reported on the way.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`Observations` (`conn/engine.rs`) → `Snapshot` in `EngineReport` (`connection/engine.rs`) → `Remains`
(`connection/session.rs`) → `HandshakeInfo` → `TlsHandshake` (diagnostics), and `Info` in
straumr-server. Suite, group, retry and peer scheme are in both `Snapshot` and `HandshakeInfo`.
`Connection` repeats them in `negotiated_version`, `negotiated_cipher_suite`,
`negotiated_cipher_suite_name`, `negotiated_group`, `peer_signature_scheme`,
`hello_retry_request_used` and `handshake_info`. Outside of `tls`, sources use `handshake_info` only;
the single accessors are used by tests.

The traits `Observed` and `SessionEngine` have four implementers and about twenty-five methods, most of
which forward. A connection is one of a closed set, so use an enum: `Opening | Client13 | Client12 |
Server13 | Server12 | Over(Remains)`. Move one `Settled` value from the engine into `Remains`. Publicly
offer `Connection::progress() -> &Settled`, whose fields are optional during the handshake, and
`handshake_info()` for the end.

`Connection::client` also stores what belongs to the session beside it: `offer`, `received`, `blocks`,
`signer` and `signer_entropy`. `Connection::explained` uses the first to rewrite an error of the engine
after the fact, by looking at whether a suite was settled. The TLS 1.3 and 1.2 clients know that they
are waiting for the ServerHello and hold the offer; they can return `OfferRefused` themselves.

## CON-062 - The meaning of TLS errors is owned by the diagnostics crate

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`Error::into_io` picks the public `io::ErrorKind` from `self.diagnostic().class()`, and
`connector/failure.rs` sorts `UreqFailure::{Connection, Peer, Local}` by the same call. A change to an
event vocabulary in `straumr-diagnostics` therefore changes the API behaviour of the TLS crate. It
should run the other way: `Error::class()` in `tls`, and the diagnostic made from it.

The parallel enums are part of this: `TlsLimit`/`TlsFailureLimit`, `Negotiated`/`TlsMismatch`,
`RetryRequest`/`TlsRetry`. For limits the facts about one bound are in four places: its number in
`limits.rs`, its name, text and alert in `error.rs`, its class in `straumr-diagnostics`, and its number
again in the documentation of `TlsLimit`. One table macro in the style of `described!` with number,
text, alert and class would hold them, and generate the documentation.

## CON-063 - What does the private profile forbid?

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

The answer is spread over `Requested` (versions, groups, suites, shares), `IssuerPolicy::resolve`
(issuers), `Common::check(private)` (Extended Master Secret) and `ClientSettings::check_trust`
(unchecked certificates and names). The last three get the profile as a boolean through
`is_private()`. A new setting that weakens authentication is refused only if whoever adds it thinks of
it: nothing exhaustive asks the profile. Have the profile own one `admits(&self, setting:
PolicySetting) -> bool` with an exhaustive match, and have configuration ask it for each setting that
is present.

## CON-064 - Which groups count as better, and which does TLS 1.2 have?

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`NamedGroup::is_256_bit_curve` and `NamedGroup::shared_by_default` (`groups.rs`) are two exhaustive
tables that are each other's negation, and the documentation derives the second from the first. Write
`shared_by_default` as `!is_256_bit_curve()`, or put the fact in `group_rows!`. A new group could
otherwise be put on one side in one table and not in the other.

Whether TLS 1.2 has a group is asked by one method, but applied many times: `Offer::new` and
`ServerPlan::new` filter with the same `if versions == Versions::Tls12` block, `ServerConfig12::new`
filters again with `wire12`, `Ephemerals` filters by `Curve::of`, and `prove12` checks again. The
check on the peer's choice in `prove12` is right to stay. The others disappear if the plan has a list
per version (STR-100).

## CON-065 - How large is an encoded staple?

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`check_staples` adds 8 and 4 bytes and `check_status` adds 4 (`codec/extension.rs`), and
`Identity::checked` adds 5 for each certificate. The encoders are elsewhere (`certificate_status_ocsp`,
`CertificateList::encode`), and `with_len_u16`/`with_len_u24` **panic** if a body does not fit. A change
of framing without a change of these sums would turn a configuration into a panic in a handshake. I
found the sums right today. Either have the encoder give its length and compare that, or encode the
server's certificate entry when the configuration is built, as `AlpnOffer` already does for the ALPN
extension. The second also saves encoding the chain for each connection.

## CON-066 - What does a closed connection still do?

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`Engine` and `ServerSelector` each have a state machine for close, abort, alert outcome and exporter
state, and `Remains` is a third holder of the results. The outcomes for abort after close and for the
exporter agree. One does not: after `close()` before the first hello, a server for one version has an
engine that still reads, so `drive` gives `WantRead`, while a server for both has none and gives
`InappropriateState`. `Connection::close` documents this as a property of "a server still waiting to
select a version", but it follows from which class stands behind the facade. `ServerSelector::end_with`
also frames an alert record by hand beside the two record layers. STR-089 removes the second state machine.

## CON-067 - Is a TLS setting without effect an error?

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`require_extended_master_secret(false)` is refused by the private profile, which has TLS 1.3 alone,
where it has no effect. That is harmless, but `request_stapled_crl` for TLS 1.2 alone, also without
effect, is accepted. Whether a setting without effect is an error has no single rule.

## CON-068 - Whose failure is it: one question, many decoders

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

Constructors return the transport's own error unwrapped (`never_opened`, `into_original`). Open streams
return it wrapped in `TransportError`, except for errors with an OS code (`Failure::System`), which come
bare. `unmistaken` wraps only when the error could be mistaken. So evidence of origin is sometimes there
and sometimes absent, and a reader has to know which call an error came from.

Sites that answer "TLS, transport, truncated or local":

- `StreamFailure::of`, `failure_cause`, `transport_error` (`stream/failure.rs`)
- `UreqReport::walk` (`connector/failure.rs`): `Truncated` is a connection failure, the rest by class
- `FailureCause::wire`, `stands` (`straumr-server/src/failure.rs`), `said` (`straumr-server/src/time.rs`),
  `hooked` (`straumr-server/src/web/runtime.rs`)
- `TlsFailure::new`, `Error::broken` (`straumr-http/src/error.rs`)
- `fault` (`straumr-proxy/src/connector/proxy_tls.rs`), `broken` (`connector/leg.rs`), `connector/report.rs`

`Truncated` shows the drift risk best. It is a TLS error by type, class `Truncated` in diagnostics,
`Connection` for ureq, `Transport` for the server and for both proxy sites, `TlsCause::Tls(Truncated)` for
`failure_cause`, and `ErrorKind::Truncated` for HTTP by `io::ErrorKind`. Each choice is defensible. That
`== Error::Truncated` is spelled out separately at each site is the problem.

**Move.**

- Constructors are not bound by `Read`/`Write` and can return a typed error:

  ```rust
  enum HandshakeFailure<W = Infallible> {
      Tls(tls::Error),            // includes alerts and refusals
      Ended,                      // EOF without close_notify
      Transport(io::Error),       // exactly as the transport said it
      Local(WorkerFailure),
      Wait(W),                    // the caller's own reason, from new_awaiting
  }
  ```

  `W` matters. Today an error from the `wait` callback of `new_awaiting` goes through `not_heard` and is
  latched as if the transport had said it. The server puts a `WireTimeout` payload in and takes it out
  again (`handshake_error`). It could return its own type.
- For the `Read`/`Write` surface keep `io::Error`, but give it one private payload that always records the
  origin, OS codes included, and one public decoder: `StreamFailure { Closed, EarlierPanic, Ended,
  Tls, Transport, Local }` with "unmarked, not from a stream" as its own answer. `raw_os_error` would then
  be reached through the decoder. That is a visible change and worth it.
- `straumr-proxy`'s `Wire` marker can then go, and so can its copy of the text "the connection under TLS
  failed", of which there are three.

## CON-069 - What a timeout means for a stream that is over

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`straumr_time::terminal_timeout` is the shared rule: `TimedOut` and `WouldBlock` become `ConnectionAborted`.
Two wrappers record it. `straumr_time::over` uses `Over`, found by `ended_by`. The TLS stream uses
`TransportError`, found by `transport_error`. The unit test `terminal_timeouts_keep_the_transport_cause`
compares the two, which holds two copies in step for the cases it tries.

Readers have to ask both, and one does not get it right for all inputs. `FailureCause::wire` looks at
`said.kind() == TimedOut || ended_by(said).is_some()`. For a TLS stream `said` is the original error under
`TransportError`. If the transport said `WouldBlock`, that is neither, and the cause is `Transport`. The
same `WouldBlock` through `over` is `Timeout`. It takes a transport that reports a final timeout as
`WouldBlock`, so it is an edge case, but it is the drift that two representations invite.

**Move.** `terminal_timeout` and the wrapper have one owner in `straumr-time`. `Failure::Below` stores the
result of `over`, or a typed `Ended::TimedOut(io::Error)`, and there is one question, `timed_out(&io::Error)`.

Next to it are other small policies on the same kinds: `lasting` (keeps `TimedOut`), `over` (does not),
`Blocking::output` (`TimedOut` is final), `Blocking::read` (`TimedOut` can be repeated). The difference
between the read and the write is deliberate and right. It deserves a named table in one place, since it is now
expressed as two `match error.kind()` arms that look like an accident.

## CON-070 - The end before the answer

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`TlsStream` waits by default until our answer to a TLS 1.2 close_notify is out before it gives the end.
`end_before_answer()` turns that off. In production code `TlsSession::open` (`straumr-http`) and the TLS
opening in `straumr-server/src/web/runtime.rs` both call it. `Acceptor::accept_async`, `accept_http2`,
`TlsSession::into_connection`, `web/drive.rs` and `transport/stream.rs` tell the reader in documentation
to do so. A forgotten call shows only with a TLS 1.2 peer that says goodbye and takes nothing more,
where a pooled or parked connection then looks alive.

The public `accept_async` returns a stream without it, and its own documentation says who needs it.

**Move.** Make the choice part of construction and impossible to forget, or reverse the default and
let whoever wants the wait ask for it. An `EndPolicy` argument also replaces the public setter plus the
internal chain `AsyncReadMode` / `BlockingReadMode` / `ReadMode` with its two `From` impls and an associated
type of `Port`.

A related decision made by callers: a session whose key is `SigningKey::External` can never be run by a
`TlsStream`. `straumr-http` and `straumr-server` each call `check_automatic_signing` beforehand, and any
other user learns it as `ManualSignatureRequired` in mid-handshake. If `TlsStream` took a
`DrivableConnection`, obtained from a configuration that passed the check, nobody could forget.

## CON-071 - What does it mean if ending the output says `NotConnected`?

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

The question is whether a shutdown that finds the peer already gone is a success.

| Site | Answer |
|---|---|
| `poll_end`, `straumr-tls/src/stream/asynchronous.rs` | success, after one more flush (`Ending::Unsure`) |
| `OutputEnd::poll`, `straumr-ws/src/driver/teardown.rs` | flush, then `NotConnected` if that does not finish |
| `shut_output`, `straumr-ws/src/blocking.rs` | success, no flush |
| `BlockingTunnel::close`, `straumr-proxy/src/connector/tunnel.rs` | success, also retries `Interrupted` |
| `WriteEnd::finish`, `straumr-server/src/goodbye.rs` | a separate outcome, the caller decides |
| `interrupt`, `straumr-server/src/blocking/endpoint.rs` | success |

These already differ in substance. The server considers "sent" and "peer had gone" different, since the
end of a reply without a length depends on it. Over async TLS that information does not reach it, because
`poll_end` returns `Ok`.

**Move.** The server's `WriteEnd { Sent, Disconnected }` is the right type. Put it into `straumr-time` beside
`TimedSocket::shutdown`, with the retry of `Interrupted`, and let the TLS stream report it.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

| Site | Answer |
|---|---|
| `Sealed for TimedSocket`, `shut_output` | success |
| `OutputEnd::poll` in `driver/teardown.rs` | unsure, flush to find out |
| `poll_end` in `straumr-tls/src/stream/asynchronous.rs` | `Ending::Unsure`, flush to find out |
| `WriteEnd` in `straumr-server/src/goodbye.rs` | `Disconnected`, the caller judges |
| `goodbye` in `straumr-http/src/session/shutdown.rs` | `Failed` |
| Tokio refusal in `driver/opening.rs` | reported failure |

`OutputEnd` and TLS's `Ending` are the same state machine written twice. `OutputEnd` also needs `handshake_done`, a WebSocket fact, so that fact is pushed down through `Sealed::say_goodbye`, TLS and the dialled stream. Two paths then lose it: `shutdown_with` drops the argument, and `Stream::shutdown` passes `false`. So the same dialled stream can end differently through `shutdown()` and through `shutdown_with(|s| s.shutdown())`.

Owner: `straumr-time`, as `enum OutputEnded { Sent, AlreadyGone, Unconfirmed }`, plus the one state machine that produces it. The stream reports, and `Driver::departed` alone judges.

After a refusal, `NotConnected` from ending the output is swallowed by the blocking adapter (`Sealed::shut_output`) and reported as `WsCleanup::Shutdown` by the Tokio adapter if the stream passes it on. See this entry.

## CON-072 - Waiting for a signer beside the peer

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

Four sites decide how to wait: the closure in `TlsStream::new` (descriptor or sleep, never hears the peer),
`await_signer` in `stream/blocking.rs` (rules only), `Wire::await_signer` in `straumr-server/src/tls/stream.rs`
(polls socket and descriptor), and `wait_for_signer` with `await_signer_async` (a timer, or a thread
that polls in slices of `straumr_time::SAMPLE`).

- Only the server's version listens on a socket. A blocking client over a `TimedSocket` with a slow token does
  not notice that the peer left, though `new_awaiting` exists for that. `straumr-time` should offer a wait on
  "this socket or this descriptor", and `TlsStream::new` should use it where the transport can.
- The async driver spends a thread for each descriptor wait although the application has a reactor.
  `Readiness` is documented for use with `AsyncFd`, but the async constructors have no hook to pass such a
  wait in. `new_async_on` takes a clock and nothing else. Add the counterpart of `new_awaiting`. With tokio,
  register the descriptor by default and use the thread only where there is no reactor.
- `await_signer_async` reads without a `Port`, so it has its own handling of interruption, of the count and
  of failure. The comment gives the reason. With "external work is outstanding" as a state of the core
  (the check that the engine hands out, in `todo.md`, and STR-103) it would be the same path.

Types: `SignerInput` fills a `&mut Option<usize>` behind the caller's back, and the result `Awaited` is
returned separately. Returning one value, `Heard { peer: Option<Received>, signer: Option<..> }`, says it all
at once. The error of a wait is untyped there as well (CON-068). `Awaited` is also the name of an internal
type in `reactorless.rs` and of a variant of `AsyncReadMode`: three meanings in one module tree, one public.

`SignerPause` belongs with `HandshakeSigner` in `tls/signer.rs`. The sans-IO documentation in `tls/` already
points up to it in the crate root.

## CON-073 - When is the budget of a poll used up, and what follows?

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`READS`, `STEPS`, `WRITES`, `RETRIES` and `LOSS_POLLS` are all `usize = 32`, so any one could be passed for
another unnoticed. They are counted in five styles: `reads == READS`, `writes >= WRITES`, `taken == STEPS`
on an atomic, a countdown in `Again`, and `unheard <= LOSS_POLLS`. The handshake keeps `writes` in an atomic
of `Turn` and copies it into and out of `Polled` for each step.

The answer to "the budget is used up: who is woken and what is returned" is written twice in
`asynchronous.rs`, in `Polled::output` (too many interruptions) and in `Port::write` (too many writes): wake
both unless `Final`, return `Nothing` to a `Reader` and `PutOff` to others. They agree now, and a change to
one would not be noticed in the other.

**Move.** `Budget<Reads>` with `take() -> Option<()>`, one `fn exhausted(&self) -> Stop<Halt>`, and a `Turn`
that owns all budgets of a poll and is borrowed by `Polled`. The atomics are there only so that the future
is `Send`. A `Turn` that is owned by the future and passed by `&mut` would not need them.

## CON-074 - "What does a valid outgoing request look like?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`ClientConn` has three ways to send one:

| Path | Host, duplicate host | `Expect` | Lengths | Output |
|---|---|---|---|---|
| `send_request` with `Request` | `Request::add_field` | `add_field`, enum `Continue` | `FieldLines::push` | `&mut Vec<u8>` |
| `send_request_with_proxy_authorization` | as above, then `check_proxy_authorization` | as above | a second `field_layout` by hand | `&mut Vec<u8>` |
| `send_connect` | its own loop over `check_request_field` | its own `expects \|= ..` | its own `field_layout` sum | `impl Output` |

`client/tests.rs::a_connect_without_a_request_is_the_same_connect` compares the first and the third over 15 cases and
6 states. That is the test of two copies that this review was asked to look for. The two production users are
`H1Engine::begin_prepared` (paths 1 and 2) and the proxy's `Connect::request` (path 3).

Paths 2 and 3 exist because `Request` owns a copy of its fields and `send_request` takes a `Vec`, so a login would be
copied into memory that nobody wipes. The cause is the signature. A borrowed request head
`RequestHeadRef { method, target, fields: &[HeaderField], generated: &[HeaderField], body, .. }`, written to any `Output`,
with check, measure, reserve, write as four steps, covers all three:

- `H1Engine` would no longer copy a `HeaderMap` into `FieldLines` and then into the output. Its comment says that this
  was judged not worth "a second, borrowed input to the core's writer that can undo a partly written head". With the
  check before the write there is nothing to undo, and `send_connect` already works that way.
- `H1Engine::Output` already wipes on growth. It could be passed as it is, and not as `&mut self.out.bytes`, which goes
  around that wiping and relies on `write_request` reserving at the right moment.

The server has exactly this for responses (`ResponseHeadRef`, the trait `HeadSource`), and nobody in the family uses it
there. The client needs it twice and does not have it.

## CON-075 - Six ways to send a response head

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`respond`, `respond_with_date`, `respond_into`, `respond_head_only`, `write_head`, `prepare_response(..).commit(..)`, and the
internal `respond_dated` / `start_response` under them. The server drivers use only `prepare_response` and `commit`
(`straumr-server/src/exchange.rs`, `web/drive.rs`). `respond` is used in tests and examples. The other four have no
production caller, and with `write_head` goes `ResponseHeadRef`, the trait `HeadSource`, the generic `plan_response` and
`commit_response`, and `prop_writer.rs` and `head_only.rs`, which prove that the variants agree.

Keep `prepare(&head)?.commit(date, out: &mut impl Output)` and a convenience `respond`. `commit` takes a `Vec<u8>` today
while `write_head` takes an `Output`; `send_continue` and `send_informational` take a `Vec` too, `send_body` an `Output`.

## CON-076 - May this request have a body, and what is said of it?

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

Responses have one owner, `OutgoingBody::announce`, and h1 and h2 both use it. Requests have none:

- `RequestSetup::prepare` (`client/prepare.rs`): body to encoder, `content-length: 0` for POST/PUT/PATCH, CONNECT and
  TRACE.
- `Section::request` (`h2/conn/outgoing.rs`): CONNECT and TRACE again, from the `content-length` field and `end_stream`.
- `H2Engine::begin_prepared` (`straumr-http/src/session/http2.rs`): `announce_empty(..).then_some(0)`, written by the
  driver, since the h2 engine does not do it. A direct user of `h2::conn::ClientConn` gets no `content-length` on an
  empty POST.
- `RequestBuilder::body` (`straumr-server/src/web/build.rs`): `!body.is_empty() || announce_empty(..)`.

**They already disagree.** CONNECT declared with length zero (`Request::content_length(0)`) is `BodyNotAllowed` in h1,
where any encoder but `Discard` is refused, and accepted by h2, which tests `n > 0`. TRACE with a body of unknown length is
refused at the head by h1; h2 sends the head and stops the first data byte.

Owner: `OutgoingBody::announce_request(kind) -> Result<Announced, UsageError>` in `message.rs`, beside `announce`. h2 should
get a request head made from the same outgoing request type, as `h2::conn::ResponseHead` is made from `Response`.

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- **Does a request without a body say `content-length: 0`?** In HTTP/1.1 the engine decides
  (`client/prepare.rs`, `RequestSetup::prepare`). In HTTP/2 the driver does (`announce_empty` in
  `session/http2.rs`), and the engine does not know the rule. Anybody else who drives the HTTP/2 client
  sends `POST` without a length.
- **May `CONNECT` or `TRACE` have content, and may `Expect: 100-continue` go without?**
  `RequestSetup::prepare` for HTTP/1.1, `Section::request` for HTTP/2, and `RequestPolicy::check` for
  `TRACE` before both. Same answers, with different errors: `BodyNotAllowed` and `ContinueNeedsBody` against
  one `SendError::Body`.
- **Which fields may TRACE carry?** One owner for the name rule (`fields::trace_credential`). Three
  callers, which is a deliberate re-check and fine.

Owner: a version-neutral outgoing request plan in `straumr-http-core`, with a writer for each version. See
STR-118.

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`UploadPlan` holds length and expectation, then each engine turns it into fields. HTTP/1 calls `content_length`/`chunked`/`expect_continue` on the core's builder, and the core decides about an empty body with `announce_empty`. `H2Engine::begin_prepared` builds `content-length` and `expect` by hand and calls `announce_empty` itself. `Prepared` should carry the decision (`Announce::{Nothing, Length(n), Unknown}` plus expectation) so the engines only write it.

## CON-077 - "Does this request expect a 100, and does that mean anything?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

Recognising it (`name == expect` and any element `is_continue`) is spelled out in `parse/interpret.rs::scan_fields`,
`Request::add_field`, `Request::forward_from`, `ClientConn::send_connect`, `h2/conn/outgoing.rs`, and
`straumr-ws/src/server/request.rs`. A lint in `brokkr.toml` guards the spelling of the constant, not the decision.

"An expectation without content is void" is decided in `interpret_request` (`framing != None`, ignore),
`RequestSetup::prepare` (`ContinueNeedsBody`, refuse), `Section::request` in h2 (`SendError::Body`, refuse), `forward_from`
(drop) and `UploadPlan::new` in `straumr-http` (no plan, so no expectation).

The state after that has four machines: the public `ContinueState` in `client.rs`, a private `ContinueState` in `server.rs`
with other variants, the `Continue` enum of the builder, and `UploadPump::expect: bool` in the server. The pump keeps its
own answer to "is a 100 still due" beside the engine's, and if they differ the connection dies with `Failed::internal`.
The engine should answer: `ServerConn::continue_due()`.

Owner: a module `expect` with `Expectation::of(fields)`, `Expectation::meaningful(body)` and the two state machines. The
client's `ContinueState` is used by `straumr-http` for HTTP/2 as well, so `client.rs` of HTTP/1.1 is the wrong home for it.

## CON-078 - "How does a section of field lines spend its budgets?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`SectionBudget` owns the numbers but not the walk. The order (line against the tighter allowance, then the section with
two bytes left for the empty line, then the count, then add) is written three times: `LineScan::advance`, the closure
`record` in h2's `map` together with `tail.left < 2` at the end, and h2's `check_trailer_limits`. `over_budget` in h2 repeats
the start line part. They agree today, and `trailers_over_a_limit_of_http1_are_refused_for_the_first_of_them` checks some
of it.

Give `SectionBudget` the cursor: `admit(line_len) -> Result<(), OverLimit>` and `end() -> Result<(), OverLimit>`.
`LineScan` keeps only `allowance()`, which it needs before the line has ended.

## CON-079 - "Do these spans describe these bytes?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- The scanner and interpreter make them.
- `OwnedRequestHead::set_headers` edits bytes and reads them again with both. Good.
- `OwnedRequestHead::set_path` edits bytes and then shifts every offset by hand: `origin.end`, `target.end`,
  `start_line`, `head_end`, each field, and `host`. Whoever adds a span to `RequestInfo` must know to add it here. The
  compiler will not say so.
- `validate` behind `check_layout` checks it with a third reading of the request line, the field lines, the host rules and
  the end of the head: 100 lines, plus the 19 variants of `InvalidHead`. Its only callers outside the crate's tests are in
  `devtools/fuzz/src/heads.rs`. `UsageError::InvalidHead`, the public variant for it, is constructed only by tests.

Let `set_path` splice and re-read like `set_headers`. If the cost matters, a `RequestInfo` that keeps the target relative
to itself needs no shifting there. Then delete `check_layout`, `validate`, `InvalidHead`, `UsageError::InvalidHead` and the
`import` half of `raw/tests.rs`. The fuzz target already compares the edited head with a fresh parse of the expected text
(`assert_eq!(Ok(&head), read_request(..))`), which is the stronger check.

## CON-080 - "What kind of response is this status?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`response_kind(method, status) -> ResponseKind` is the intended owner, and beside it are:

- `Status::disposition() -> Disposition`, which ignores the method and so cannot see a tunnel.
- `Status::hands_off`, `FinalStatus::handoff_candidate` (which asks `response_kind(Kind::Connect, ..)` as a trick),
  `FinalStatus::switches_protocols`, `ServerConn::would_hand_off`, `Persistence::hand_off`, `Status::is_informational`
  (includes 101), `InterimStatus` (does not, nor 100).

`interpret_response` computes the `ResponseKind`, uses it and drops it. `ClientConn::poll_head` then works it out again from
`info.persistence` (is it a handoff?) and `info.status.disposition()` (is it interim?). Two classifications of one status
decide one branch.

Give `ResponseKind` the variants `Continue` and `Interim`, keep it in `ResponseInfo`, and delete `Disposition`. `straumr-ws`
would match on the same type. `Informational`, `Interim` and the event `Informational` should become one word.

## CON-081 - "Which class does this field name belong to?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`fields.rs` is the home, but the answer is spread over a partial enum and several lists: `Role::of` (8 names), `HOP_BY_HOP`,
`TRAILER_FORBIDDEN`, `is_h1_managed_field` (hop-by-hop plus `content-length`), `is_h2_connection_specific` (hop-by-hop
except two names, filtered by string comparison), `ReservedHeader::for_name` (which mixes `Role` with the list and a
special case), `HopByHop::forward_request_field` (three `ReservedHeader` variants), and `eq_ignore_ascii_case` of `host`,
`expect`, `date`, `connection` and `upgrade` in place in `fields.rs`, `out/request.rs`, `out/response.rs`, `client.rs` and
`raw.rs`. Adding a hop-by-hop field to `HOP_BY_HOP` silently makes it forbidden in HTTP/2, because the exceptions are what
is listed there.

One `const` table, a row per name, columns for hop-by-hop, HTTP/2-forbidden, trailer-forbidden, reserved reason and role,
would make each decision visible at the name. `credential_bytes` is a substring policy and stays apart.

The list also exists as `reference::TRAILER_FORBIDDEN` in `straumr-test-http1`, and a unit test asserts that both are the
same set. So the reference cannot disagree with the crate about it: it is a copy and no second opinion. `MAX_FIELDS` and
`MAX_BODY` there are the same.

## CON-082 - Is this an upgrade, and to what?

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

- Request, received: `scan_fields` + `interpret_request` (`upgrade_token && upgrade_offer && Http11`).
- 101, received: `UpgradeOffer::switches_to_offered` lists `Connection` and `Upgrade` again itself.
- WebSocket request: `Listed` in `straumr-ws/src/grammar.rs`, then also `request.is_upgrade()`.
- WebSocket response: `ClientHandshake::verify_http`, again by itself.

**They disagree** on malformed lists. For `Connection: a b, upgrade` the core says that it is an upgrade and ws refuses it. On
versions, the core reads `HTTP/1.2` as 1.1 by policy (`parse_version`), and ws refuses it with `wire_minor() != 1`, while
RFC 6455 asks for "at least 1.1". `RawHead::wire_minor` exists only for that check, so the policy is owned twice.

`scan_fields` already computes `upgrade_token` for responses too, and drops it. Keep it in `ResponseInfo`.

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

http-core's `scan_fields` sets `upgrade_token` and `upgrade_offer`, and `RequestHead::is_upgrade` combines them. `ServerHandshake::numbered` re-reads `Upgrade`, `Connection` and `Expect` with
`Listed` under a stricter rule (one malformed member spoils all), and then asks `is_upgrade()` too, answering `MalformedHead`. As far as I can tell that last branch cannot be reached: a list that passed `Listed` always
satisfies the lenient one. The strictness is a deliberate choice, but it is about HTTP lists, not WebSocket.

`Expect: 100-continue` without a body is a real difference: http-core reports `expects_continue() == false`, as meaningless, and this crate refuses with 400 `UnexpectedBody`. The facts exist in http-core but are not
exposed. Expose them there (`connection_options` well-formed, expectation present) and make this function one list of rules over accessors. The field loop with a dozen locals would go.

The version rule differs as well: http-core reads `HTTP/1.2` to `HTTP/1.9` as 1.1, as its own documentation says, while `numbered` and `verify_http` go to `raw().wire_minor()` to refuse them. RFC 6455 section 4.2.1 asks for
"HTTP/1.1 or higher", so for requests http-core's reading seems the right one.

**Refusals of openings with an HTTP version of 1.2 to 1.9** seem stricter than RFC 6455 for requests (this entry).

## CON-083 - "Is there a request to answer?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`response_version`, `send_continue` and `send_informational` each match on the phase and answer differently for one state:

| State | `respond` | `send_informational` | `send_continue` |
|---|---|---|---|
| no head yet | `NoRequest` | `InterimNeedsRequest` | `ContinueNeedsBody` |
| closed or upgraded | `ConnectionGone` | `InterimNeedsRequest` | `ContinueNeedsBody` |

`ContinueNeedsBody` is also what the client reports for a wrong `Expect` in a request. A machine caller cannot tell "the
connection is gone" from "too early" for interim responses. One private `fn exchange(&mut self) -> Result<&mut Exchange, InvalidState>`
should decide.

## CON-084 - "Must the connection close because the body was not read?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`ServerConn::response_persistence` decides `CloseReason::UnreadBody`. `Exchange::before_reply` in the server decides the
same from its own upload state and calls `set_keep_alive(false)`, so the reason becomes `Disabled`. The server has cause to
ask separately (the parser runs ahead of the application), but it has no way to tell the engine why. An engine call that
takes a `CloseReason` would keep it.

## CON-085 - "What may a field value hold?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`check_field_parts` (h1) and `check_value` (h2) each combine `field_text_run` with a comparison of `trim_ows` lengths, and
`validate` in `raw.rs` does it a third time. `test_a_value_holds_the_same_bytes_everywhere` holds the h2 one to the rule. Both
should call one function that returns `FieldRule` (STR-112) and map it.

## CON-086 - "What happens when the caller's buffer got shorter?"

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`UpgradeHeadScan::follow` starts over. `HeadReader` in `straumr-ws`, wrapped directly around it, keeps its own `last_len` and
fails with `BufferShrank`. Two contracts for one buffer, and the inner one is unreachable through the outer.

`UpgradeHeadScan` also refuses a bare CR earlier than `LineScan` does, which its documentation admits changes the error by
arrival. `sections.rs` needs `early_bare_cr` and a branch per case to model that. Either `LineScan` should do it for
everybody, or nobody should.

## CON-087 - How far has the output got, and what has left?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

Sites:

1. `OutputQueue { consumed, required, units, unread_answers }` in `conn/buffers.rs`. For a client,
   `discard_unstarted` decides which queued requests are taken back when the connection fails.
2. `WriteSpan` and `Session::unsent` in the client's `session.rs`, which decide "not sent" on their own,
   from a head's byte range within the queue, and record it as `Dispatch::NotSent`. That is what allows a
   request to be made again.
3. `H2Engine::probe_bytes` and `ping_end`, which work out when the `PING` has been handed over. The engine
   holds this exactly, as `Probes::normal`'s `OutputEnd`.
4. `Conn::written`, `owed` and `confirmed` in the server's `web/h2.rs`, a second copy of `consumed`.

Do they disagree today? I found no case. But the engine and the session each decide whether a request can
be repeated safely, and nothing connects the two. If `discard_unstarted` changed what counts as a unit,
the session would go on reporting by its own reading.

Owner: the engine. `fail` should say which streams it withdrew. `consume_output` can report
"probe handed over". A per-stream `sent(stream) -> Unsent | Partly | Whole` replaces `WriteSpan` for
HTTP/2.

Inside, `OutputEnd` is a proper type. `Connection::output_end()` and `acknowledged()` return raw `u64`. From
there:

- The server keeps `written: u64` and `owed: u64` (`web/h2.rs`), a comparison of positions with nothing to
  say that they are positions of the same output.
- The client keeps three counters of the same queue as distances: `WriteSpan { ahead, end }`,
  `Exchange::tail` (`session.rs`), and `H2Engine::probe_bytes` (`session/http2.rs`), all `usize`, all
  decremented by hand on each write.

Make it a public `OutputPosition` with no arithmetic but comparison, minted only by the engine. this entry has the
other half: the engine should answer the questions these numbers are kept for.

## CON-088 - What becomes of a refused field section?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

The question: which code goes to the peer, which events the caller sees, and whether it is charged.

| Case | Code | Events |
|---|---|---|
| Client, malformed head or trailers | `PROTOCOL_ERROR` | `Rejected`, then `Reset` |
| Client, too many interim heads (`Interim`) | `CANCEL` | `Rejected` alone |
| Client, interim heads too large together (`InterimListSize`) | `PROTOCOL_ERROR` | `Rejected`, then `Reset` |
| Client, head over the list size | `PROTOCOL_ERROR` | `Rejected`, then `Reset` |
| Server, malformed request | `PROTOCOL_ERROR` | `Rejected` alone |
| Server, bad trailers | `PROTOCOL_ERROR` | `Reset` alone |
| Server, oversized request head | none, answered | `Request(Err(..))` |

They already disagree. Two limits on the same thing, the interim responses to one request, get different
codes and different event sequences, depending on whether the count or the bytes ran out first. And a peer
that exceeds a local, advisory limit is told `PROTOCOL_ERROR`, although `OverLimit` itself is documented as
"the peer need not have broken any rule".

The sites are `StreamError::code` (`conn/error.rs`), `reset_for_peer` and its `rejection_only`
(`conn/mod.rs`), `refuse` and `request_block` (`conn/server.rs`), and the docs of `Event::Rejected`,
which have to describe the exception.

Owner: `Rejection`. It says its code and whether it is a violation or a limit. There is one event for the
end of a stream, with `Local(StreamError::Fields(rejection))` as its cause. `Event::Rejected` goes.
A request that never became a stream is the one distinct case, and needs one variant of its own.

`reset_for_peer` in `conn/mod.rs` does this:

```rust
let rejection_only = if let StreamError::Fields(reason) = error && R::CLIENT {
    self.events.push_back(Queued::Rejected { stream, reason });
    code == ErrorCode::CANCEL
}
```

Whether an `Event::Reset` follows is read back from the number that goes to the peer. Change the code
for too many interim responses and the event stream of the public API changes with it. See this entry.

## CON-089 - Is there room for one more request, and what is a refusal?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

Sites:

- The engine, `request_block`: `streams.len() + closing.len() >= max_concurrent_streams`.
- The server driver, `Conn::admit`: `places() >= max_streams`, which counts synchronous work that
  outlives its stream.

Counting different things is legitimate. The consequences differ without need:

| | Engine refuses | Driver refuses |
|---|---|---|
| Wire | `REFUSED_STREAM` | `REFUSED_STREAM` |
| Reset budget | charged | free (`Connection::reset` never charges) |
| Operator | `Http2Error::Request(TooManyStreams)`, a failure in `Phase::Head` | `turned_away(Refusal::Streams)` |

One client doing one thing is a protocol failure to the operator in one case and an admission refusal in
the other. Owner: the engine, given a "reserved places" number by the driver. Then there is one check, one
charge and one report. If two checks stay, `TooManyStreams` should at least reach the operator as
`Refusal::Streams`.

The client has a small twin: `cfg.limits.h2_streams` is passed to the engine twice, as
`try_max_concurrent_streams` (`client/config.rs`) and as `client_stream_limit` (`session/http2.rs`). On a
client the first only sizes budgets and the second is the admission limit. See STR-143.

## CON-090 - How full may the output be?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- `Config::max_output`, through `data_room`, for `DATA`.
- `tuning::OUTPUT`, in `write_section`, for the size of one section and for starting one. This is also the
  default of `max_output`, so the two look alike until somebody sets it.
- `tuning::web::OUTPUT` (64 KiB) and `ENGINE_OUTPUT` (twice that) in the server, checked in `fill`.
- `limits::OUTPUT_HIGH_WATER` (16 KiB) in the client, checked in `poll_upload`, `begin_next` and `written`.

The drivers do not use the engine's answer. The server ignores `Event::Writable`, and the client turns it
into `Step::Control`. A driver wanting a lower mark is fine, but it should set it: one setting in the
engine with a high-water mark, used for data and sections, and `Writable` as the single signal. BUG-049 and BUG-050
are both this decision drifting apart.

## CON-091 - Can this stream send now?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- `send_data` (both windows and the room).
- `next_writable` with `take_writable` and `can_write_data`.
- The `WINDOW_UPDATE` arm, with `room && s.take_writable()`.
- The server driver's `Stream::is_ready` (both windows, not the engine's room), and `settle`, which
  recomputes "shut" and "starved" from the two windows.

They agree except for the room, which the driver covers with its own mark. Owner: the engine, as
`send_state(stream) -> Ready(n) | StreamShut | ConnectionShut | OutputFull`. `settle` needs the reason to
decide whose timer runs, which is why it rebuilt the logic.

## CON-092 - What does a frame mean on a stream that is not open?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Connection::identity` classifies a stream into six cases, and that is the right idea. Each frame then
interprets the class by itself: `late_data`, `late_section`, `late_reset`, `stream_error`, the
`RST_STREAM` arm, the `WINDOW_UPDATE` arm, `response_block`, `request_block` and `update_priority`.
`Violation::IdleStream { kind, stream }` is constructed at five of them. `late_data` also looks up
`recent_resets` itself, between two uses of the identity.

The answers form a table (frame kind by identity) of error, control charge, or free within a bound. Write it
as one function with one exhaustive match, `fn stray(kind, identity, end, len) -> Result<Paid, Fail>`. That
turns the class of bug the tests hunt case by case
(`late_frames_on_a_forgotten_stream_do_not_end_the_connection`, `a_frame_on_an_even_stream_is_on_an_idle_one`)
into a missing arm.

## CON-093 - May this response have a body, and what does its head say?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- `OutgoingBody::announce` (`message.rs`), for HTTP/1.1 and for `h2::conn::ResponseHead::make`.
- `Section::response` (`conn/outgoing.rs`), with `allows_framing_fields`, `must_be_empty` and
  `ResponseFraming`.
- `response_kind(method, status)` is evaluated three times for one HTTP/2 response: in
  `ResponseHead::make`, in `ResponseHead::send`, and in `Section::response`.

`test_it_agrees_with_http_1` in `conn/response.rs` holds `ResponseHead` in step with HTTP/1.1 over
methods, statuses and body kinds, which is the "copies held by a test" case. That test does not cover raw
`send_headers`, which goes by other rules: a 304 may declare a non-zero `content-length` there, and through
a `Response` it may not.

Owner: one `ResponsePlan`, computed once from the method, status and declared body, consumed by both
versions' writers. `Section` then takes a plan and cannot disagree with it.

## CON-094 - Is the body over its limit?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

HTTP/1.1 checks the declared length and the running total in the engine. For HTTP/2, `with_config` sets
`with_max_body(BodyLimit(u64::MAX))`, and the server driver does both itself: `request` compares the
declared length, `Stream::take` keeps `received: u64`. The engine already counts the bytes it still
expects, in `Half::Content(Option<u64>)`. A cap per stream belongs there. The docs of `request_limits` ("the
size of a body is for the caller to judge") explain a gap rather than a reason.

## CON-095 - Did the peer contradict its own word that it did nothing?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Role::untouched` with `peer_outcome` in the engine (no response head, not even an interim one), and
`Record::unprocessed` in the client's `pipe/progress.rs` (`observation != Head && (refused || NotSent)`),
fed by the `seen` callback. The rule for `REFUSED_STREAM` is the same in both, kept apart. They agree
today. The `NotSent` half is the session's own (CON-087). The other half should be taken from the engine's
event as it stands, without a second observation of heads.

## CON-096 - Do the windows grow?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

The server keeps `Http2::adaptive_window: bool` beside an engine `Config` that has `growth: WindowGrowth`,
and turns it into two things that must agree: `WindowGrowth::FIXED`, and whether it calls `poll` or
`poll_at`. If either is forgotten the feature is off without a sign. Inside the engine, "a sample is out" is
in both `Bdp::sent_at` and `Probes::adaptive`, and the current window is in both `Bdp::window` and
`Windows`. The growth ceiling is enforced by `grow_window` while `Bdp::grow` clamps to
`tuning::WIDEST_WINDOW`.

Owner: `WindowGrowth` alone decides. `poll_at` with `FIXED` is already harmless, so drop the driver's bool
and always pass the time. `Bdp` should own its ping's position and its ceiling.

## CON-097 - How many interim responses?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Limits::max_interim` and `Config::max_interim`. `Config::new()` copies the default of `Limits::new()`, and
`Config::request_limits(limits)` does not carry the value over, so `limits.with_max_interim(3)` has no
effect on HTTP/2 and nothing says so. `straumr-http` sets both by hand in `derive`.

## CON-098 - Who marks the boundary of a client's frame?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

Every whole frame a client writes must be followed by `OutputQueue::boundary()`, or a later
`consume_output` panics ("each client write has a boundary"). `write_frame` does that, `grow_window` does it
separately because it calls `frame::settings_frame` on `out.bytes`, and `send_preface` writes to `out.bytes`
and relies on `out.preface()`. There should be one way to append, inside `OutputQueue`, with `bytes`
private.

## CON-099 - Is this an extended CONNECT?

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Form::of` classifies the request in `map`, and `Mapped` carries `scheme`, `method` and `protocol`.
`Step::Request` then keeps only `(head, Option<Scheme>)`, and `ReceivedRequest::new` decides the form again
from the scheme and a search for `:protocol` in the list. `ServerConn::protocol(stream)` is a third copy,
kept with the stream. `Section::request` uses `Form::of(method, false) == Form::Connect` one line below
`Kind::from(&request.method)`. Carry the form from `map` to the event.

## CON-100 - Has this caller stopped being polled?

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

A parked future must not hold others up. Four mechanisms decide when a caller counts as absent:

| Site | State | Who acts |
|---|---|---|
| `gate.rs`, `Hold::Open(end)` | a turn not taken | the gate's `Attendant` |
| `dial.rs`, `State::{ready, end, absent}` | a dial not driven | the `Attendant` through `Dial::help` |
| `session/waiting.rs`, `Offer::end`, `Seat::absent` | an offer not taken | the connection's pump, through `Capacity::lapse` |
| `pool.rs::admit`, `patience` and `over` | the leader waiting for a hidden place | the caller itself |

All use `OFFER_TIME`. The comment on that constant (`socket/tuning.rs`) says they have to stay
equal so that "each layer give[s] a stalled caller the same chance". That is one decision held in
step by one constant and four state machines. See STR-163 for the owner.

## CON-101 - Was the connection already in the pool?

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- `call.rs` answers with `ReservationSource::{Inventory, Dial}` and allows a replay for the first.
- `Evidence::reused` and `H1Engine::reused` answer with the request's ordinal on the connection.

They disagree for a shared dial. The caller that checks the connection in gets
`ReservationSource::Dial` and no replay. A waiter that finds a place on that same new connection
a moment later gets `Inventory`, so it may replay, though `connection_reused()` can say
`Some(false)`.

It is sharper for a dial that its caller left. `Checkout::Dialed` hands over a connection that may
have sat unattended for up to `HANDOVER_TIME`, one second, which is exactly the kind that can be
stale. Whoever takes it over is recorded as `Dial` and gets no replay, although it did not dial.
Decide replay from a property of the connection (idle or unattended since when) and record it with
the reservation.

## CON-102 - Which failures mean that the connection went away under the request?

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- `policy.rs::repeats`: `ConnectionClosed`, `Transport`, `Truncated`, `GoAway`, `PingTimeout`.
- `Display for Error`, for adding the peer's `GOAWAY`: `ConnectionClosed`, `Transport`,
  `Truncated`, `OriginTls`, `ProxyTls`, `PingTimeout`.
- `Session::refusal`: anything becomes `ConnectionClosed` if the request had not begun.
- `straumr-proxy` `document.rs::judge`: `Truncated`, `Transport`, `ConnectionClosed`.
- The rustdoc of `Replay::StaleConnection`, in prose.

They differ on TLS. A pooled connection that the server ends with an alert is `OriginTls` for a
request that has begun, and is not replayed. For one still queued on the same connection it is
`ConnectionClosed`, and is. The unit test in `policy.rs` lists `OriginTls` among the kinds that
are not repeated, so this may be meant, but the difference then hangs on a race. The pump knows
the fact. Record "the connection ended" in `session::Loss` and stop inferring it from kinds.

## CON-103 - Did it run out of time, and whose fault is it?

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

*Time:* `ErrorKind::classification().timeout`, behind `Error::is_timeout`, counts the client's own
limits. `straumr-proxy/src/pac/script/load.rs::ran_out` counts `TotalTimeout`, `ConnectTimeout`,
`DialError::Silent` and `DialError::Expired`. Both can be right for their purpose, but the second
exists because the first cannot say "the system gave up waiting".

*Fault:* `HttpFailure::level` in the diagnostics treats local, socket, worker and TLS setup
failures as this host's, but not a cancelled task. `Says::Here` in `load.rs` takes `TlsSetup` and
all of `Local(_)`, a cancelled task included, and that choice decides whether a PAC failure is
cached. `straumr-ws` counts only `Local(Socket)` among its connect failures and puts the other
local ones under `Connector`.

**Wanted:** one method beside the kinds, `ErrorKind::party() -> Party { Request, Host, Peer, Proxy,
Time }`, or two if time is orthogonal, with the three consumers built on it.

## CON-104 - Smaller decisions of the HTTP client with two owners

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

- *Which excess is reported, the range or a limit?* `ResponsePlan::open` lifts the wire limit when
  `exact <= wire`, and `BodyBudget::accept` prefers the range when `exact <= ceiling`. The same
  precedence twice, for two limits. Give the budget all three.
- *What does a followed redirect imply for dispatch?* `History::redirect` starts from `MaybeSent`,
  and `Evidence::redirect` joins `MaybeSent` again.

*How are HTTP/2 streams limited?* `Config::derive` puts `h2_streams` into the core's
configuration, and `H2Engine::new` applies the raw setting once more with
`client_stream_limit`. The compiled settings should be complete.

## CON-105 - "Is this content in a coding?"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

| Site | Rule |
|---|---|
| `request::is_coded` | any list element other than `identity`, empty fields do not count |
| `Reply::compress_for` | the field exists at all |
| `dispatch::Endpoint::call` | `is_coded`, unless the body is known to be empty |
| `media::uncoded` | `is_coded`, also for an empty body |
| `coding` in `crates/straumr-http/src/decode.rs` | parses every element, unknown or several are "pass on" |
| `is_identity` in `crates/straumr-http/src/resume.rs` | exactly one field that is `identity` |
| `crates/straumr-proxy/src/pac/script/document.rs` | splits on `,` by hand, `identity` and empty do not count |

Disagreements today:

- A reply with `content-encoding: identity`, or an empty one, is "coded" for `compress_for` and is not
  compressed, while the same field on a request means "not coded".
- For a request with an empty body and `content-encoding: gzip`, the route says yes and `req.json()` says
  415. Tests hold this in place on purpose (`no_reader_takes_a_coding_for_the_content`), but it is one
  question with two answers inside one request.
- An empty field is "no coding" on the server and in the PAC reader, and `ResumeError::ContentEncoding` in
  the client.

Owner: http-core, beside `ContentCoding`. For example `ContentCodings::of(fields) -> { None, One(coding),
Other }`, over the shared list splitter. Better still, see STR-223: the coding is a property of the body.

## CON-106 - What is a byte range?

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`conditional::ByteRange` (server) and `Span` in `crates/straumr-http/src/resume.rs` are the same type with
the same invariant, one stored as start and count, the other as start and exclusive end. `bytes a-b/n` is
formatted in `files.rs` and in `resume::upload`, `bytes */n` in `files.rs` and `resume::probe`, and parsed
in `resume.rs`. The unit and its case rule are in `conditional::range` and in `resume::byte_range`.

`ByteRange` also cannot be used well by an application. `conditional::plan` is public so that a handler can
serve its own representation, but the mapping of a `Plan` to status and fields is private in
`files::Meta::plan`. Everybody who uses `plan` decides again that a 416 needs `content-range: bytes */n`,
that a 304 keeps `etag` and `vary`, and that a 206 has `accept-ranges`.

Owner: a `range` module in http-core for the types and both field forms, and a public
`Representation { meta, .. }.answer(&req, |range| body)` in the server that `Embedded`, `Directory` and
applications all use.

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

*Byte ranges.* `resume.rs` parses and writes `Content-Range` and `Range`,
`straumr-server/src/web/{conditional,files}.rs` does the opposite halves, each with its own span
type and number parser. Client and server each decide what a range means. A `ContentRange` and a
`ByteRange` in `straumr-http-core` would own it, next to `EntityTag`, which both sides share.

## CON-107 - What does a failed lookup by the system's resolver mean?

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

| Site | What it does |
|---|---|
| `socket/dns.rs::ask_system`, `short_of`, then `DialError::lookup` / `of_system` | std resolver plus an `errno` trick. Everything not recognised is `Unreachable` |
| `straumr-proxy/src/pac/script/names/system.rs` | calls `getaddrinfo` itself on Unix, same `errno` trick, and separates `Missing`, `ForNow`, `Local` by `EAI_*` code. On other systems it reads `WSAHOST_NOT_FOUND`/`WSANO_DATA` |

The comments explaining the `errno` evidence are near copies of each other. The answers differ:

- **Temporary failure** (`EAI_AGAIN`, `EAI_FAIL`): the proxy says `ForNow`, the dialler says `Unreachable`. The documentation of `DialError::Unreachable` admits this for Unix, where std drops the code. On Windows std keeps the code, and `of_system` ignores it all the same.
- **Too many addresses**: 256 for the dialler (`ANSWERS`), 64 for PAC (`DNS_ADDRESSES`).

This matters because `Unreachable` is acted on. In `straumr-proxy/src/connector/verdict.rs` it becomes `Evidence::Failed` against a proxy whose name was looked up. In `pac/script/document.rs::judge` it makes the script's server `FetchFailure::Unreachable`, which that function's comment says lets everyone who shares the cached result go past the script. So a short DNS outage can read as "there is no way to the script". That chain is from reading; I did not reproduce it.

Owner: one resolver module in the connect crate of STR-162, returning `Missing | Unknown | Local | TooMany`, used by both. `DialError` needs a variant, or a typed cause, for "nobody could say". `straumr-http` forbids unsafe code, so the `getaddrinfo` call has to sit in a crate that allows it.

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`pac/script/names/system.rs` calls `getaddrinfo` itself and distinguishes missing, for
now, and local. `crates/straumr-http/src/socket/dns.rs` (`ask_system`, `short_of`) and
`socket/failure.rs` (`DialError::lookup`) ask through the standard library with the same
`errno` technique and the same reasoning in comments. They disagree: a name server that
did not answer (`EAI_AGAIN`) is "nobody knows" to a script and `Unreachable` to a dial,
and `Unreachable` is what lets a lookup go past a PAC script and marks a proxy as down.
Each also has its own pool of 16 threads and its own limit on addresses.

Owner: `straumr_http::socket::dns`, with the finer result, used by both. The PAC
engine would drop its `libc` and `errno` dependencies, and dials would gain the
distinction.

## CON-108 - Who retries a failed trust load, and who shares the failure? (they disagree)

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- `tls/roots.rs::Configured`: whoever joins a load under way shares its outcome, failure included. The module comment gives the reason: callers must not load one after the other, or with a slow source the last one times out without hearing why.
- `straumr-proxy/src/connector.rs::FirstTrust::get`: only the caller that ran the load gets the error. Each waiter wakes with `result = Ok(())`, finds no value, clears the attempt, and one of them loads again. With N waiters and a failing source that is N loads in a row, each blocking.

`FirstTrust` is exactly the case the other comment warns about. Owner: one shared-load primitive (`offload::Shared` is most of it) with a blocking and an async wait.

## CON-109 - After a failed write, which failure is told?

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

The question "a write had failed, and now something else ended it: which one is the reason?" is answered in `session.rs` by:

1. `Session::complete`: the dead writer wins over an unclean end
2. `Session::end`: becomes the source of `UploadCutShort`, if the upload was cut
3. `Session::judge`, per exchange: the dead writer replaces any timeout
4. `Session::judge`, idle: returned when `search_end` passes
5. `Session::ended`: the dead writer wins over whatever the end of input means
6. `pump`, after `received` fails: the dead writer wins over the protocol error
7. `pump`, after a read error: the dead writer wins, unless the read error is a peer's alert and the writer's has no TLS error

There is also `tick` returning `None`, where `dead` is taken as the result. Only site 7 knows the alert exception. I found no path today where another site needs it, but nothing says so, and nothing would notice a new one. With the state of this entry this is one method: `fn reason(self, found: Found) -> Error`.

`Session` and `pump` hold: `recovery.dead: Option<Error>`, `recovery.search_end`, `recovery.held`, `broken: bool`, `silence_ruled_out: bool`, `offered: bool`, the pump-local `fault: bool`, and per exchange `last_wait` and `UploadStop::{WriterFailed, EarlyAfterFailure}`. Their legal combinations live in comments ("Unlike `dead` this stays"). They describe one progression:

- `Open`
- `OutputLost { error, search_end, held }`: reading on for a last answer
- `Over { by: OurFinding | Transport | PeerEnd }`: decides between farewell, close and skip

As an enum, "write after `dead`", "farewell on a broken transport" and "search end without a dead writer" could not be expressed. It also gives finding this entry its owner.

## CON-110 - Does this I/O error say that the peer has gone?

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

| Site | Kinds |
|---|---|
| `session.rs::is_reset` | `ConnectionReset`, `BrokenPipe`, only without a payload |
| `straumr-server/src/failure.rs::is_gone` | those, `ConnectionAborted`, `NotConnected` |
| `straumr-ws/src/driver/mod.rs::departed` | those, `NotConnected`, and `ConnectionAborted` only with a system code |

The WebSocket comment gives the reason for its last rule: Windows can report a reset as an abort, while an abort without a code is one of our own timeouts. The HTTP client lacks that rule, so there `connection_ended_without_input` would stay false on Windows in that case (inferred). Each site asks a slightly different follow-up question, but the base fact is one. Owner: `straumr_time::sockets`, next to `write_failed`, which already normalises a related Winsock quirk.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`Driver::departed` accepts `BrokenPipe`, `ConnectionReset`, `NotConnected`, and `ConnectionAborted` only with an OS code. It is careful because `over()` produces `ConnectionAborted` for our own timeouts. `is_gone` in `straumr-server/src/failure.rs` accepts every `ConnectionAborted` and relies on a separate `CutShort` test. The fuzzer's `losses.rs` has a third list without `ConnectionAborted`. An upgraded connection crosses from one rule to the other.

Owner: a `Departure` classifier in `straumr-time`, next to `over` and `ended_by`, since only that crate knows which `ConnectionAborted` it made itself.

*Hunter `test-kit`; paths relative to `crates/`.*

| Site | Kinds |
|---|---|
| `family-tests/tests/common/mod.rs`, `allow_disconnect` | broken pipe, aborted, reset, not connected |
| `straumr-ws/tests/dial.rs`, `disconnected` | the same four |
| `straumr-proxy/tests/support/mod.rs`, `Peers::record` | those and `UnexpectedEof` |
| `devtools/bench/src/http/peer.rs`, `disconnected` | without `NotConnected` |
| `straumr-server/src/failure.rs`, `is_gone` | the four |
| `straumr-ws/src/driver/mod.rs` | end of file too, and aborted only with a code of the system |

They disagree. The production answers belong to other scopes, but they show what is missing: inside
this family a `ConnectionAborted` without a system code is a *timeout* in disguise
(`straumr_time::over`). Every test list accepts it as "the client left", so a server-side timeout in
a peer is excused as a disconnect. The question should have one function in `straumr-time`, beside
`over`, that knows this distinction. The kit's peers should use it.

## CON-111 - Local failure or timeout, when both hold? (they disagree)

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- `race.rs` (`Window::Complete`): a local failure beats `Expired`, and the documentation of `DialContext::dial` promises it.
- `transport.rs::Target::dial`: if the error is `Local` and the deadline has passed, it is reported as `ErrorKind::ConnectTimeout` with the local error as its source.
- `transport.rs`, `Unix::connect`: `Local` stays `ErrorKind::Local(Socket)`, whatever the time.
- `straumr-proxy/src/connector/attempt.rs::undialled` and `accept`: `Local` stays local.

The same event therefore gives `ConnectTimeout` directly, and `Local(Socket)` through a proxy or a Unix socket. It decides whether `Error::is_timeout` is true. Owner: `Error::from_dial`, given the deadline.

## CON-112 - How much of the request has the transport taken, and has any of the password left?

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

Three trackers, each fed separately:

- `WriteSpan` with `Session::offered`: bytes ahead, first byte, last byte, giving `Dispatch`
- `H1Engine::{head_left, head: Dispatch, read_at, began_at}`: its own `NotSent/MaybeSent/Sent` for the forward proxy
- `straumr-proxy/src/forward.rs::Watched` and `logins::sending`: a flag flipped around each `poll_write`

I went through the arms of `Session::write` and they agree today: `Pending`, `Ok(0)` and an interruption count as nothing taken, a failure as "maybe". But `Session::write` does this by setting `offered` up front, clearing it in four arms, and calling `wire.write_failed()` in one, `H1Engine` infers it again, and `sending` has its own rule. A wrong answer here means a password judged by a response to a request that was not complete. The first two should be one: the session tells the engine's forward part what `WriteSpan` found. `Watched` can stay as a deliberate independent check at the stream, if it is named as that.

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`logins::sending` with `forward::Watched` records it at the stream. `crates/straumr-http/src/session/http1.rs` records `head: Dispatch` for the same bytes and hands it over in `ForwardExchange::response`, but not when the exchange is dropped. `Watched` closes that gap, through a `Weak<AtomicBool>` that the permit registers on the stream (`Permit::watch`, `Writing`, a lock class, and an `OutOfOrder` misuse if two overlap).

The two agree in the cases I compared: pending and zero are nothing, a failure is "maybe". The duplicate is defended by third-party drivers and by panics. Still, a `ForwardExchange` with `writing()` and `wrote(n)` around the write it already approves in `before_write` would have the fact in one place and drop the registration.

## CON-113 - What is owed to a stream that opened but nobody took?

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- `straumr-proxy/src/unclaimed.rs::Unclaimed`: one attempt at `close_notify`, contained, not while unwinding
- `straumr-ws/src/dial/guard.rs::DialIo`: one attempt at `poll_close`, only if nothing of the request is stuck, with a report
- `transport.rs::held_to`: a transport that comes too late is dropped without a word. That includes one from the proxy connector, whose `Claim` was settled just before
- `client/gate.rs` and `client/pool.rs`: a finished dial nobody takes over is discarded, also without a word

Two crates decided that a peer should hear that the end was meant. The crate that owns `Transport` did not. Owner: `Transport` itself, as a guard until `into_parts`.

## CON-114 - Smaller decisions of the HTTP transport with two owners

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- **May this TLS policy be used?** `TlsPolicy::config` tests `Disabled` and `Conflict` at the top and has arms for both again below that cannot be reached. `check` says a disabled policy is fine, `check_required` says it is not, and callers choose.
- **Which core limit is which client limit?** `http1.rs::peer_kind` ends in `_ => Protocol`, and `http2.rs` maps every other rejection limit to `ResponseHeaderList`. A new limit in the core is mislabelled without a compile error. The core should offer an exhaustive enum of response limits.

**No Tokio runtime.** `Home::current`, `client/call.rs::send_until` and `straumr-ws/src/dial.rs::prepare` each turn that into `InvalidRequest::Runtime`. `Driver::try_clock` should return the typed failure.

**Host and port of an origin.** `OriginHost` has them parsed. `straumr-proxy`'s `Target::from_url(request.origin.url())` derives scheme, host and default port again from the URL.

## CON-115 - Is a failure of the system's wait permanent?

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `retryable_wait` (`blocking/listener.rs`): only `OutOfMemory` and `WouldBlock` are retried. Anything
  else is `PollWaitFatal`, and the server ends.
- `Beside::rest` (`blocking/rest.rs`): any error but `EINTR` breaks this way of waiting, and the
  handler falls back to sampling.
- `web/park.rs::watch`: every error is retried for ever, with the comment that even a permanent
  failure must leave the worker serving deadlines.

The consequences may rightly differ. The classification should not: the same errno from the same call
ends a server in one place and is a retry in another. `straumr_time::sockets` has `poll_failure`,
private, with a fourth opinion on `WouldBlock`. Owner: a `PollFailure::{Interrupted, Shortage,
Permanent}` in `straumr_time::sockets`, next to `wait`, sharing `tcp::exhausted`. The accept loop
could then also survive the permanent case by sampling its non-blocking listeners, as the handler
wait does for its client, instead of ending the server.

## CON-116 - Which ends of a connection are nobody's failure, and who is told?

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `Failed::handshake_interrupted`, asked by `Slot::failure` for the handshake phase only.
- `ServerPhase::waits`, in `straumr-diagnostics`, asked by `Running::drop` and `Unfinished::failure`
  in `web/runtime.rs` and by `Ending::drop` in `web/blocking.rs`.
- `Ended::Cut` in the Tokio connection task, for a stop or an eviction during the accept hook, and
  again after it by `stop.stopping() || place.evicted()`.
- `Starter::start`: a failed setup is silent if `slot.closing() == Place::Shut`.
- `failure::goodbye`, `Purpose::ExcusedCleanup` and `Closes::is_stopping` in `goodbye::close`.
- `excused` and `parting` in `web/h2.rs`.

I found no contradiction, but each driver assembles the rule from different parts, and the
conformance table is what holds them together. Note where one of the parts lives: `ServerPhase::waits`
is server policy ("abandons no application work") on a vocabulary type of the diagnostics crate.
Owner: one function in `failure.rs`, `verdict(phase, failed, called_back) -> Told | Excused`, that all
owners of a connection's end call.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**Sites:** `runtime::Unfinished::failure`, `runtime::Running::drop`, the `match result` at the end
of the task in `runtime::Server::run`, the end of `runtime::serve_connection`,
`runtime::Socket::settle`, `blocking::Ending::drop`, `Slot::failure` (with
`handshake_interrupted`) and `failure::settle`.

All of them answer: was this the server's own doing (a stop, an eviction, a cut-off while it only
waited), or something to report? The two `Drop` guards show the drift: that of Tokio looks at
`Ending::Active`, so an HTTP/2 connection that has excused itself is silent; that of the blocking
server has no such thing, because `blocking::Line` never overrides `Link::disposition`, whose
default does nothing. I found no way for this to show there today, since a last run ends the
connection first. But nothing would tell if that changed. A handshake that the server interrupts is
judged by a `select!` on one side and by looking at the error on the other.

**Owner:** a `Verdict` beside `goodbye.rs`: from the phase, the reason, whether the server called
the connection back and whether it was excused, to `Silent` or `Report(Failed)`. Both guards and
both servers ask it.

## CON-117 - When does the time for a head begin, and which budget is it?

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Exchange::{poll, finish}` answers for HTTP/1.1 with `idle`, `since` and `deadline`.
`head_deadline` in `web/h2.rs` answers for HTTP/2 with a `match` over `(self.idle,
timeouts.idle)` and `self.served`. They agree today: idle budget only after a served request, else the
head budget from the start of the wait, a new head budget once a head has begun. The rule is subtle,
and a change to `HeadTimeouts` has to be made twice. A small `HeadClock` with `served(now)`,
`begun(now)` and `end()` in `exchange` can serve both, since neither side needs more than instants.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**Sites:** `Exchange` (`new`, `poll`, `finish`) for HTTP/1.1 and `h2::Conn::head_deadline` with
`track_head` for HTTP/2.

Both apply `HeadTimeouts { head, idle }`: the time for the first head from the start, `idle` between
requests if it is set, else `head` from the end of the last one, and a new `head` once one has begun
after an idle wait. They agree today, by reading. The two are written so differently (a stored
deadline against one computed on each call) that a change to one would not suggest the other.

**Owner:** `HeadTimeouts::end(served, idle_since, begun)`, used by both. The claim of the place for
a head has the same shape: `Exchange::decide` and `h2::Conn::{admit, busy, request}`.

## CON-118 - Which protocol does this connection speak?

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `Protocols::web(cfg.http2)` decides what the handshake offers, called in `Socket::open`
  (`blocking/transport.rs`) and in `web/runtime.rs`.
- `drive` in `web/drive.rs` decides again: `cfg.http2.filter(|_| w.multiplexes())` against
  `tls.alpn == Some(Http2)`, and answers a mismatch with `InvalidSetting::Http2Off` or
  `Http2Unsupported`. Its comment says that no listener here can get there.
- `Acceptor::accept_http2` offers HTTP/2 without knowing the driver, and relies on the caller to put
  the `Info` into `ContextInfo::tls`. If that is forgotten the stream passes for cleartext.
- `tls::Protocol` here and `transport::Protocol` in `straumr-http` are two enums with two copies of the
  ALPN mapping and of "nothing selected means HTTP/1.1". An unknown selection is
  `InvalidSetting::UnknownProtocol`, `InvalidInput`, here, and `TransportFailure::UnexpectedAlpn`,
  `InvalidData`, there. The peer or the configuration is to blame depending on the crate.

Owner: one `HttpProtocol` in `straumr-http-core` with `alpn()` and `from_alpn()`, used by both sides.
And let the offer be a value that comes back from the handshake: `Acceptor` takes the driver's
capability and returns a stream typed with what was agreed, so `drive` receives `Http1`, `Http2` or
`Cleartext` and has nothing to check.

## CON-119 - May this response hand the connection over, and what is answered if it cannot be sent?

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Driver::send` (refuses every one), `stub::Reply::reply` (`self.hand_off ==
conn.would_hand_off(..)`), and `answer` in `web/drive.rs` (`tunnel`, `unread`, `takes`). Each
combines `ServerConn::would_hand_off` with its own means and makes `HandoffRefused` itself. The
callback driver and the stub could go through one `Exchange::handoff(conn, status, offered)`, with the
web driver's extra condition on unread input made explicit there. That a tunnel must not begin behind
unread input holds for every driver.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`drive::answer` and `h2::job::answer` share `furnish`, `Unsent::stand_in`, `Blocks` and `ended`, and
the comment at `drive::answer` says which parts are each protocol's own. That is well done. Two
decisions are still made on both sides: whether the reply is a refused handoff (see STR-204), and which
bodies may carry trailers. For the first, both have to ask the engine and then look at `ReplyBody`.

**Owner:** `stage::furnish` could take the outcome of one `Reply::handoff(kind)`.

## CON-120 - Is the stub satisfied?

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Counts::verified` tests `incomplete == 0 && unmatched == 0 && remaining.iter().all(0)`.
`Finished::check` tests `incomplete != 0 || unmatched != 0 || outstanding_rules != 0` on a
`Verification`. They agree now. The first answers `Stub::verified()`, the second decides whether the
drop panics, so a new condition in one of them would let a test pass that says it is not verified.
Put `Verification::is_satisfied()` there and use it for both.

The stub also builds a `DeliveryFailure` in two ways: `DeliveryFailure::report`, which sends the
diagnostic, and a literal in `PendingReply::send`, which does not because `Stub::start_on` reports the
returned error later. Separate `of(phase, &Failed)` from `report`.

## CON-121 - How does an HTTP/1.1 upload go on, and what does its failure mean?

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

"Is the upload's total over" is asked in `UploadPump::poll`, `UploadPump::need`, `Driver::collect`
(see BUG-072) and `UploadState::{open, delivered}` through `is_late`. The first two are one answer checked
twice. The third contradicts them in a corner. The fourth is a separate clock and deadline pair in
`UploadState::total`, given the same values by the caller.

There are three HTTP/1.1 upload loops over the same `UploadPump`: `Driver::collect`, `Upload::run` in
`web/drive.rs`, and `Upload::{read, arrived, wait}` in `web/blocking.rs`. `ReadOrigin` and
`ReadFailure` were a good step, since all three now classify a failed read in one place. The order of
"time, then parse, then deliver" is still each loop's own.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**Sites:** `drive::Upload` (Tokio, a caller's blocking stream, memory) and `blocking::Upload` with
`Lent`, `Lease`, `Fetching` and `Borrowed` (the blocking server).

Both answer on their own: how much of the body the peer still owes (`Upload::attend` and
`Upload::look`), how the bytes left are counted, what a full parser means, when `Continue` goes
out, when a wait counts against the client (`pump.waited`), what happens once nobody wants the
rest, and which phase a failure has. The *classification* of a failed read has one owner already,
`UploadPump::failed`, and that is the pattern to follow.

**Do they disagree?** I found no difference in what the peer sees. There are differences in form:
the first charges `waited` only after a good read, the second also after a failed one, and only the
first has an origin (`ReadOrigin::Gather`) for reads that did not wait. The second calls such a read
`Waited`.

**Owner:** a sans-IO `UploadCore` in `src/exchange/upload.rs` that has the pump, `left`, `broken`
and the `UploadState`, and says what is next: `Deliver(bytes)`, `Send(interim, deadline)`,
`Read(deadline)`, `End` or `Failed`. The two drivers keep what is really theirs. One feeds a
channel, the other lends the connection to whichever thread reads. That lending is justified: on
the blocking server a synchronous handler holds the only thread.

## CON-122 - Smaller decisions of the server with two owners

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- "A failed operation that can be made again": `matches!(kind, WouldBlock | Interrupted)` is written
  out in `Conn::blame`, `Conn::note`, `Wire::await_signer`, and in `straumr-ws` in `blocking.rs` and
  `driver/teardown.rs`. `straumr_time::lasting` is its complement. Export `is_transient` beside it.
- Rounding a duration up to milliseconds with a minimum of one: `TcpOptions::effective_user_timeout`
  and `Keepalive::new`, with the same expression. See STR-195.
- `method_name` in `stub.rs` lists the registered methods by hand. `straumr-http-core/src/method.rs`
  owns that list, in a macro that says it also determines `Allow`. Offer `Method`'s registered name
  from there. A new method would otherwise show as "extension" only in the stub.
- `NO_CAPACITY` is the named owner of 503, and `Reply::late` in `web/reply.rs` writes
  `SERVICE_UNAVAILABLE` directly. That may be a different fact, a request out of time, but then it
  deserves its own name.
- `BodyFormat { Json, Form, Multipart }` and `Format { Json, Form, Multipart, Query, Path }` in
  `failure.rs` are two enums for "what it was read as", the first a subset of the second.

## CON-123 - Whether the client is still there

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**Sites:** `runtime::Inlet::poll_gone` and `drive::Socket::look`, and a third one below the web
layer, `src/blocking/transport.rs`, `Conn::probe`.

Each loops up to `PROBE_READS` times over a `DISCARD_BLOCK` buffer and decides about the end of
input, an interruption, a full buffer and an error. The first two agree on all but one point: an
interrupted read ends the look on Tokio, which comes back later, and is tried again at once by the
other. Only `Ahead::wants` and `departed` are shared.

**Owner:** `Ahead`, which holds the state already:
`fn look(&mut self, owes, read: impl FnMut(&mut [u8]) -> ..) -> Found`. `Found { Quiet, More, Full }`
exists in `drive` and is the right result.

## CON-124 - Whether a source is late, and what comes first

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

**Sites:** `runtime::Socket::source`, `drive::Socket::pull`, `h2::job::Page::source`,
`quiet::Joining::poll`.

The rule is: the source's own error counts however late; then the end of the connection; then
silence. Three of the four implement that order by hand, around calls to `Quiet`. The comment "As
on the blocking driver" in the first is how they are kept in step. `Page` leaves the connection out,
because its answer to that is dropped elsewhere. `Joining` measures silence by a rule of its own
that has to match `Quiet::in_time`.

**Owner:** `Quiet::poll`, taking `alive` as `Joining::poll` does already. What is left in the
drivers is how to wait.

## CON-125 - What `write_timeout` allows

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

One setting, four rules inside the web layer:

| Where | Rule |
|---|---|
| HTTP/1.1 (`drive::send`, `Sink::send`) | a whole budget for each piece of up to a block; progress inside of it does not count |
| HTTP/2 (`Conn::stall`, `Stream::stall`) | `Pace`: time spent waiting for each `BLOCK` bytes |
| a parked session (`Outbox`: `moved`, `date`, `Stall`) | begins anew with *any* byte that the peer takes |
| a session that took over (`Taken::write`) | a budget for each call |

`TransportConfig::write_timeout` documents the first two (and the callback server, which has a
fifth: one budget for the whole response). The session rules are described at `blocking::Stream`,
and the one of a parked session is on purpose.

They differ in what a slow peer can hold. A peer of a parked session that takes one byte just
before each timeout keeps the queue, up to `session_output` (32 MiB by default), for as long as
`connection_timeout` lets it. On HTTP/2 the same peer is cut off after one budget for each 16 KiB.

**Owner:** `Pace`, which has the right model. Use it in `Outbox` for the queue, and for HTTP/1.1.
If a session is to be more generous, say so in the setting and not in the mechanism.

## CON-126 - When a connection is over

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`time::budget` is the formula. Who applies it to what is decided many times over:

- `Life::budget` (blocking), the intended owner.
- `Outbox::cutoff` and `blocking::parked`'s `in_time`, which rebuild it from `total` and the stop.
- `Pump::arm`, which computes `min` of the stop's deadline and `total` by hand.
- `Exec::end`, a copy of `total` alone, and `Worker::run`, which passes `total` on as a number.
  `Worker::start` and `Conn::attached` each make a `Life` for the same connection.
- `runtime::connected` with `total`, passed as a bare `Deadline` through `Host`, `Socket`,
  `Ashore` and `timed`.

And *why* it ended is a second question with two answers: `drive::Cut` has `Life` for the blocking
server and `Task(Arc<runtime::Ends>)` for Tokio.

**Owner:** one `Life`, cloneable, over `Hall<D>`, with `end()`, `budget()` and `reason()`.
`runtime::Ends` is that type with a different name. `Cut` then has one variant beside `Dropped`, the
generic driver no longer knows either of its drivers, and `Outbox` takes a `Life` in place of
`stop`, `total` and `clock`.

## CON-127 - "What may be done to bytes that something describes?"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`compress_for` has a list of fields that rule out a change: `etag`, `last-modified`, `content-range`,
`digest`, `content-digest`, `repr-digest`, `content-md5`. The same knowledge appears as:

- advice to applications in the documentation of `filter_body` and `without_header`
- a proxy rule for trailers in `Reply::trailers` ("compression skips replies with pending trailers because
  a digest may describe the original bytes")
- `decode` in `crates/straumr-http`, which changes the bytes in the other direction and removes only
  `content-length` and `content-encoding`, leaving digests and `etag` as they were

So the client hands out a decoded body beside a `content-digest` of the encoded one, and the server treats
that combination as forbidden. I do not claim that this is a bug, because the client may mean to show what
was received. But it should be one stated rule. Owner: `crates/straumr-http-core/src/fields.rs`, as a
classification of field names, with `Reply::without_representation_fields()` for layers.

## CON-128 - "What does a negotiated answer have to say?"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Vary: Accept-Encoding` is written by `files::Meta::plan`, `coding::refusal`, `compress_for` through
`app::vary`, and the capacity branch of `compress_for`. Only one goes through `vary`, which avoids repeats.
The 406 copies the `vary` of the reply it replaces, and the 503 a few lines below **does not**: it sends
`Accept-Encoding` alone, although `Vary: Origin` or `Accept-Language` may have been there. A cache is
unlikely to keep a 503, so the effect is small, but this is exactly the kind of drift to expect here.

Owner: `coding.rs`, with one `Negotiated` that knows the preferences, adds the field and makes both the 406
and the 503. `app::vary` has nothing to do with `App` and should live there too.

## CON-129 - The cap on automatic collection

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Body::receive` applies the collection limit of the route itself. The `Json` and `Form` extractors read it
out of the body and pass it back in, four times. The `Multipart` extractor does it a fifth time.
`Request::json(cap)` and the others ignore it, as documented. A new extractor that forgets it is unbounded
up to the route limit, and nothing would notice.

Let `Body` own it: `collect(Cap::Route)` or `collect(Cap::Bytes(limit))`, with `Cap` a required argument.

Two further copies of one decision here:

- The default collection limit is taken from the *wire* limit `crate::Limits::new().max_body()` in
  `routes.rs` and again in `src/blocking.rs`. It is a number in its own right and belongs in `tuning.rs`.
- `CollectionLimits::tighten` takes the minimum of each field of `multipart::Limits` by hand. A new field
  there would be forgotten in silence. It should be `multipart::Limits::tighten`, destructuring both sides.

## CON-130 - Which reply a failure gets

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`BodyError::status` is a good single table, but it is not the whole answer. `reply::unreadable` adds
`accept-encoding: identity` for one variant. A handler that writes `Response::new(error.status())`, the form
used in the examples of the callback server, loses that field. Beside it, `cors::preflight` maps a
`FieldError` to 400, `media::declared` maps the same type to 415 through `DeclarationError`, and
`FieldError`, `CookieError` and `WalkError` have no mapping to a `Reply` of their own.

The typed errors also all pass through `io::Error` on their way to `Reply::error`, and are found again by
downcasts, in `From<io::Error> for Reply`, `Failed::handler` and `h2::job::learned`. That is a type erased
and recovered within one function call in the case of `PathError`, `NoValue` and `ContentError`.

Proposal: `BodyError::response()` as the only source, and an internal
`enum HandlerError { Body(..), Refused(..), Rewrite(..), Value(..), Path(..), Other(io::Error) }` behind
`Reply::error`, with a public view that can be matched.

## CON-131 - "Is this a retrieval?"

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`conditional::plan` has `matches!(method, GET | HEAD)`, `files::method_refusal` uses `MethodSet`, and
http-core has `fallback_method`, `announce_empty` and `Kind`. `QUERY` is registered in
`crates/straumr-http-core/src/method.rs`, but `plan` answers a matching `If-None-Match` on it with 412, and
`announce_empty` says that an empty `QUERY` needs no `Content-Length`. Both are worth checking against the
specification of `QUERY`, which I did not have at hand. The method table is where such answers belong.

## CON-132 - What does the 101, and the refusal, look like? Two renderers each, held in step by a test

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- 101: `Decision::write_fields` (raw) and `Decision::response` (`upgrade.rs`, as a `Response`).
- Refusal: `write_refusal` (`server/acceptor.rs`) with `fields::refusal_fields`, and `RequestRefusal::response` (`upgrade.rs`).

`raw_and_http_responses_agree` compares them for a handful of values. That is the pattern of two copies with a test between them. It takes `retry-after`,
which only one side has, and any future field, on faith. `ResponseFields { next: 2 }` in `end_to_end` relies on the number of entries in `fields::SWITCH`.

Owner: build one `Response` and let http-core serialize it, with an entry point that does not need a `ServerConn`. Both raw writers then disappear, and with them
`fields::Size`, `SWITCH` ordering tricks and several `expect`s. Also, "advertise WebSocket" follows from `status == 426` (`fields::required`), not from the
cause, so any caller of `write_refusal(426)` gets it. That should be a property of the refusal.

## CON-133 - How much output fits, and is there room for this message?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

All in terms of `pending`, `automatic`, `max_output`, `AUTOMATIC`, `CONTROL_HEADROOM`:

1. `Encoding::check_data_room`: `pending - automatic + extra <= max_output`
2. `Encoding::queue_ping`: `pending + size <= max_output` and `automatic + size <= AUTOMATIC`
3. `Encoding::pong_fits`: `pending + size <= max_output + AUTOMATIC` and `automatic + size <= AUTOMATIC`
4. `Encoding::make_room`: capacity up to `max_output + CONTROL_HEADROOM + out_pos`; a Close is checked nowhere, by assumption
5. `tokio.rs::Item::size`, `tokio.rs::poll_admit` and `Shared::check_reservation` in `tokio/split.rs`: a re-computation of every frame's encoded size and
   of the budget rule outside the engine, against a copy of `Limits`

They already disagree with the documentation: `Limits::with_max_output` says that keepalive Pings may use the headroom, and `AUTOMATIC` reserves
`KEEPALIVE_FRAME` bytes for one, but formula 2 refuses a Ping as soon as the total passes `max_output`.

Owner: the output queue, with one `admit(Class, size) -> Result<Reservation, Full>` where `Class` is `Caller`, `Pong`, `Ping` or `Close`. The bytes can only be
written through the `Reservation`. For the split sender, give the engine a pure `Limits::admits(&Message, Role)` that `admit` itself uses.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`Item::size` in `tokio.rs` recomputes the encoded size (fragments, masks, control headers, two bytes of close code). `poll_admit` compares it with `send_ahead`, and `check_reservation` in `split.rs` with `max_output`. The engine decides again in `check_data_room`. They count differently: `poll_admit` uses `buffered_output()`, which includes automatic Pongs and Pings, and the engine subtracts those on purpose. For `send_ahead` that only means that pending automatic frames make a sender wait earlier.

The blocking `queue_*` functions ignore `send_ahead` altogether, so that limit is a Tokio setting inside the shared `Limits`.

Owner: the engine, as `Connection::admit(&Outgoing, Budget) -> Admission::{Now, AfterDrain, Never(limit)}`, with `Item` moved there as `Outgoing`.

## CON-134 - Is the output given up, is the closing over, and may the transport be ended?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- Engine: `Phase::Closed { transport: Draining | TimedOut | Broken }`, `should_close_transport`, `transport_end(Drain)`.
- Driver: `Output::abandoned: Option<Abandoned>`, `Transport::{expired, read_done, shut, gone, finished}`, `can_shut_down`, `handshake_done`.

`TimedOut` vs `expired` vs `Abandoned::Deadline`, `Broken` vs `Abandoned::{Write, Stalled, Transport}` and `InputEnd::Eof` vs `read_done` are each one fact stored
twice, moved in step by `watch`, `abandon`, `give_up`, `hold` and `abort`. `should_close_transport` derives a `Drain` from the phase, the driver derives another
from `abandoned`, and both feed the same `transport_end`. The reason for the split is that the engine cannot represent "written but not flushed" (`output.dirty`) or a
half-dead transport. Since `output_blocked` and `output_flushed` are already engine calls, the engine should own the whole output lifecycle:
`Queued -> Accepted (dirty) -> Flushed | Abandoned(why)`, plus the state of the input. The driver would keep only its I/O attempts and the errors it holds for delivery.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

Engine: `Phase::Closed { by, transport: TransportEnd }`, `transport_end(Drain)`, `should_close_transport`, `expire_transport`, `closed_by_peer`, `transport_broken`. Driver: `Transport { read_done, gone, shut, expired, finished, cut_short }`, `Output { abandoned, dirty, close_out }`, `lingers`, `can_shut_down`, `wait_for_peer`, `handshake_done`.

They are kept in step by paired calls: `read_done = true` with `feed_eof()`, `give_up(Transport)` with `give_up_shutdown()`, `expired = true` with `expire_transport(dirty)`. The public answer already differs from the private one: `should_close_transport()` is true for abandoned output, while `can_shut_down()` also needs `!dirty`. A sans-IO user only gets a warning in the documentation.

The cause is small. The engine does not know what is unflushed, though it is told: `advance_output` and `output_flushed` are both public. If the engine tracked `unflushed` itself:

- `Output::dirty`, `Drain` as an argument, and the `start_driver() -> bool` guess (`bytes_out != 0`) go away
- `should_close_transport` can return a typed `TransportAction::{Keep, Flush, EndOutput, Drop}` that is right for everybody

The rest of `Transport` then becomes one enum in one place instead of five bools.

## CON-135 - When does the closing deadline start? At every site that might have ended something

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`Clock::start_ending` is called, directly or through `Connection::start_ending`, from `tick` (three times), `check_progress`, `start_driver`, and in the driver from `enqueue_at`, `hold`,
`give_up`, `abandon` and `watch`. `next_close` projects it for those who forgot. The transition `Open -> Closing | Closed` itself, in `Phase::sent_close` and `Phase::close`, cannot start it,
because it does not know the time. It is idempotent, which is what keeps this correct. With `now` as an argument (STR-236), the timer is a field of the phase and starts in the transition, once.

## CON-136 - Is a unit "in progress" for its timer? Three readings of `Activity`

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`Clock::observe_progress` and `Clock::progress_date` count a message only when it is `Waiting`. `Connection::start_progress` starts the message timer for anything but `Idle`, so also for `Buffered`, but the frame timer only for
`Waiting`. The next `observe_progress` clears the difference, so I see no effect today. Put the reading into `Activity` or, better, see STR-237.

## CON-137 - What is a valid authority for an opening?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

"Not an empty port" is asked in `grammar::opening_host`, `Authorities::parse`, `Authorities::allows` and `Origin::parse`; `WsUrl::read` normalizes it away. "A usable web host"
(`Host::is_web_host`) is asked only by `WsUrl::read` (and by `crates/straumr-http`'s endpoint). So:

- `WsUrl::parse("ws://a../")` is refused, but `Destination::new("a..", "/")` and `AcceptPolicy::with_hosts(&["a.."])` accept it.
- A received `Host: a:` is a syntax error by this crate's own reading (`ConfigError::InvalidHost` on the client), but reaches the policy as a "validated opening request" and becomes
  `PolicyRefusal::Host`, 403 "not one of this server's names", even with no allowlist. The first line of `Authorities::allows` is a syntax check that lives in a policy.

Owner: an `OpeningAuthority` type in http-core's `grammar/authority.rs`. `ServerHandshake`, `Destination`, `Authorities` and `WsUrl` hold it. `Authorities::allows` then only
compares, `ServerHandshake::authority` needs no re-parse with `expect`, and an empty port is `InvalidHost`, 400.

Next to it, `http_core::grammar::Origin::parse` trims whitespace, and each strict caller compensates: `OriginPolicy::allow` with `str::trim` (Unicode whitespace, not OWS), `ClientRequest::with_origin` with `is_visible`,
`ServerHandshake::numbered` with `is_visible`. `OriginPolicy::permits`, which is public, does not, and trims the Host in addition. Make the parser strict, and let whoever reads from a wire trim.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`WsUrl::parse` accepts hosts that `OriginHost::from_parts` refuses, such as `xn--a`. `UrlError::Connector` exists only to report the disagreement, and `connector_rejection_is_specific_to_dial` pins it. The two also see different paths: the connector, and so a PAC script, gets `/y` where the wire says `/x/%2e%2e/y` (`connector_receives_normalized_http_components`). For a tunnel the connector needs scheme, host and port. Give `Target` an endpoint made of those, and the second parser and the error variant go.

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**`Destination::new` accepts hosts that `WsUrl` refuses** (this entry).

## CON-138 - Is a frame header legal? Decoder and encoder each have the rules

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`FrameHeader::decode` and `FrameHeader::encode_to_slice` list the same rules (final control frames, 125 bytes, 2^63 - 1) with two sets of errors. The documentation promises that they are the same. With STR-234 the encoder cannot
be given an illegal header, and only the decoder decides. The 125 is applied in `ControlRef::new`, `decode`, `encode_to_slice` and, less two, in `CloseFrame::new` and an `assert!` in `queue_close`.

## CON-139 - Is this Close payload valid? Two parsers

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`check_close_prefix` and `parse_close` in `conn/recv.rs` each decide on a one-byte payload and on UTF-8, sharing only `close_status`. The early path also repeats the counting (`frames_in`, `closes_in`, `frame_generation`) that the whole-frame path and
`Controls::receive` do. They agree now. One incremental `ClosePayload::push(bytes, declared, complete)` over the same UTF-8 stream that text uses would serve both. More generally, "a frame was received" is recorded at three places in
`poll_inner`, each time as a pair of statements that must not be separated.

## CON-140 - Which subprotocol lists are valid, and which was chosen?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

Uniqueness and syntax are checked in `Offers::insert`, again in `Subprotocol::list` with a `HashSet`, and once more by http-core's `upgrade_tokens`, whose failure would come out as `InvalidExtraHeader`. `Subprotocol::offer` checks the count before
`Offers::insert` does.

The result of the negotiation has six shapes: `Selection { span, token }`, `Negotiated { selected: Option<Span> }`, `Decision::protocol() -> Option<&str>`, `Upgrade::selected_protocol()`, which *parses it back out of the rendered response*,
`SelectedProtocol(String)` on the client, and `OpeningResponse::Opened { protocol: Option<&str> }`. One owned, redacting `Subprotocol` type should be the offer entry, the server's preference and the selection for both roles.

## CON-141 - How long is a header line?

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`with_origin` and `with_header` in `client/request.rs` add `name.len() + 4 + value.len()` by hand. http-core owns that as `wire::field_line_len` (`pub(crate)`). `with_protocols` in the same file shows the better way: set the value, then call `minimum_size()`.

## CON-142 - "The output is lost. How long, and for what, do we still listen?"

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

- `Driver::unanswered`, `answer_due`, `unheard`, `next_timer` for an open connection
- `drive_client`, `receive(Listen)`, `cap(LAST_ANSWER_TIME)`, `within` for an opening
- `straumr-http/src/session.rs`, `last_wait` and `recovery.search_end`

Only the constant is shared. They differ:

| | Clock starts | Reads that say nothing, after the end | Restarts |
|---|---|---|---|
| Open WebSocket | at the first look | 64 more (`SEARCH_RETRIES`) | never |
| Opening | at the failure | none, the race ends it | never |
| HTTP session | at the failure | not examined | when an answer that has begun goes on |

Some of that is deliberate, but it is recorded only in comments. The related question "does this read error explain the lost write" is `peer_explained` in the opening and `explanation` in the driver, and "read error or loss, which wins" is applied at `take_in`, `receive` and `ask_past_loss`.

Owner: a `LastWords` state machine in `straumr-time` beside `loss.rs`, with an explicit policy (start, restart, retries).

## CON-143 - How long, and how often, is an unfinished blocking call attempted?

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

Three complete implementations:

- `complete` in `straumr-time/src/socket.rs`
- `Taken::{read, write, complete}` in `straumr-server/src/blocking/taken.rs`
- `wait` and `attempt` in `dial/blocking.rs`

Each decides: one more look after the end; no write past the bar; no wait while suspended; when to register `no_input`; when to say `news_of_loss`; `nothing_by` or a bare timeout. `Opportunity` is shared, the sequence is not. They already differ:

- A read timeout of the stream itself is `WouldBlock` from `TimedSocket` and `TimedOut` from the other two.
- `TimedSocket` and `Taken` pace a stream that lies about readiness with `Vain`. The dialled stream has nothing.
- `Wakes`, `Woken` and `room_awaited` exist only in the dialled one.

Owner: `straumr-time`, as one loop over a small `Steps` trait (attempt, wait, now, pause, look). A private trait of that name and nearly that shape is already in `socket.rs`.

*Hunter `foundation`; paths relative to `crates/`.*

Three loops implement the same protocol: attempt until something happens, one last look after the
end, nothing after the bar, a pause when readiness leads nowhere, an end to interruptions:

- `complete` in `straumr-time/src/socket.rs`, over the trait `Steps`;
- `Taken::complete` in `straumr-server/src/blocking/taken.rs`;
- `wait` with `attempt` in `straumr-ws/src/dial/blocking.rs`.

`exchange` in `waits/exchange.rs` is a fourth relative. They share `Opportunity` and partly `Vain`,
and answer the rest separately:

| Question | time | server | ws dial |
|---|---|---|---|
| interruptions past the end | 64, then `deferred` | bounded below, in `at_once` | `TURN` = 64, its own constant |
| pause after vain readiness | `PACE`, 10 ms | `PAUSE`, 1 ms | none |
| the end passed, nothing found | `WouldBlock` | `None`, then `Expired` or `nothing_by` | `None`, then `TimedOut` or `nothing_by` |
| a poll of the system that fails | final at the first refusal (`poll_failure`) | `for_application` | not applicable |

`Steps` is already the abstraction, with a scripted test (`socket/traces.rs`) that none of the other
two has. It lacks a `look()` before each attempt (server) and "what to wait for" as a result of the
attempt (server, TLS). Make it public to the family, let the policy be a value
`{ pause, misses, cuts }`, and keep one loop. The constant 64 then exists once, not as
`tuning::ATTEMPTS` and `straumr-ws` `tuning::TURN`.

How often an *interrupted* call is repeated has yet more owners: without limit in
`uninterrupted` (`straumr-tls/src/stream/blocking.rs`) and in `straumr-proxy/src/drive.rs`, under a
budget of 32 reads (`READS`) in the asynchronous TLS driver, 16 (`READS`) in `straumr-http/src/socket/unix.rs`, zero in `poll_again`.

## CON-144 - "The opening ran out of time"

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

Decided in `permit`, `within`, `drive_client` (`whole.expired()`), `By::call`, `By::expired`, `accept_by`, `by`, `accept_until`, `connect_until` and `Dialer::establish`. The error is built in `too_late`, in `before`, in `From<AnswerError>` and as `DialError::UpgradeTimeout`. `accept_by` also repeats the body of `by`. Sans-IO openings with one deadline (STR-250) need one check in one pump.

## CON-145 - "A callback panicked. How is the connection retired?"

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`WebSocket::set_keepalive`, `Shared::clock_failed`, `Checkout::drop` and the end of `Access::poll` each do: abort the core, record the cause, publish, collect wakers, unlock, wake, drop the timer, in four slightly different orders. The first is the one that wakes without `foreign` (BUG-100). The whole and split paths also differ afterwards: `Shared::set_keepalive` returns early on a panicked connection, and `WebSocket::set_keepalive` goes on into the engine.

`Checkout` is the right owner. Make it the only way to touch a `Core`, also for the whole socket, with `retire(cause) -> Afterwards`, where `Afterwards` holds the wakers and values to drop once unlocked.

## CON-146 - How long does a reader wait for the last answer, as the fuzz oracles see it?

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`devtools/fuzz-ws/src/losses.rs`, `openings.rs` and `pump.rs` define `ANSWER = 1_000`, `SECOND = 1_000`, `TURN = 64 + 1` and `TURNS = 3 * 64 + 1`. The comments name `straumr_time::LAST_ANSWER_TIME`, which is public and could be used. An oracle may be independent on purpose, but then a changed constant looks like a driver bug.

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`straumr_time::LAST_ANSWER_TIME` is public. `losses.rs` (`ANSWER`), `pump.rs` (`ANSWER`) and
`openings.rs` (`SECOND`) each restate it as `1_000`, each with a comment that names the constant. One
restatement would be a deliberate independent expectation. Three in one crate is a copy. Put one in
`line.rs`, either derived or deliberately literal.

## CON-147 - "Will a script be asked for this target, and by which engine?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

Sites: `Inner::system` and `Inner::detected` (do it), `Scripts::settings` and
`Scripts::for_kind` (predict it), `Inner::may_ask_script`, `Resolver::path_dependent`,
`inspection.rs` (`settings`, `validate`), `Snapshot::new`, `Engine::evaluate`.

They are held in step by a `debug_assert!` in `Inner::ask`, by
`only_a_script_makes_the_route_depend_on_the_path` and by
`script_backends_and_the_options_they_use`, which restates the table it tests. The cost
of drift is real: `path_dependent` decides whether HTTP connections are pooled across
paths, so a wrong "no" would send a request over a proxy chosen for another path.

Owner: the plan of STR-267.

## CON-148 - "Is this script location usable?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

Sites: `pac::location`, called by `Named::location`, `Scripts::location`,
`Scripts::for_kind` (an inline copy of the previous one), `inspection::location`,
`Engine::evaluate`, `document::fetch`; plus `wpad::fetchable`, the NUL check in
`winhttp.rs`, `url()` in `cfnetwork.rs`, and `Request::get` in `fetch`.

They already disagree on whitespace and control characters (BUG-112) and on logins (BUG-111).
`Named` holds the checked answer, yet `validate` for fixed system settings asks again
from the raw text. The size of inline text has the same pattern: `Named::text`,
`Cache::evaluate`, `PacScript::load_inline`, `inspection::inline`.

Owner: the constructor of `ScriptLocation` and of a `ScriptText` (STR-257).

## CON-149 - "Which settings source did the application choose?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`ResolverBuilder::source` holds it, `Options::requested_source` a second copy, and
"unset means desktop" is written out in `Options::build`, in `validate` and in `Debug`.
`Options::build` and `validate` each compute "helpers are used" from it. One enum with
a `Default`, kept in the plan, answers all of them.

## CON-150 - "Which desktop is this, and whose settings count?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `input.rs`: `names_kde` or empty decides whether KDE directories are gathered.
- `input.rs`: the same test again decides whether KDE variables are kept.
- `input.rs`: GNOME and MATE are known, everything else is `Issue::UnknownDesktop`.
- `system/posix.rs`, `choose`: everything that is not KDE is read as GNOME.

The last two say different things of Cinnamon, Budgie or XFCE: `validate` calls the
desktop unknown, so `checked()` fails, while the lookup reads GSettings for it on purpose
and a test (`the_running_desktop_decides`) confirms that. Owner: this entry.

`DesktopEnvironment::desktop` is the raw `String` of `XDG_CURRENT_DESKTOP`, with `""`
for "not set" and also for "not readable". It is interpreted in four places (this entry). It
should be `Desktop::{Unnamed, Kde, Gnome, OtherAsGnome}`, made once.

## CON-151 - "What does a bypass list mean that is not text?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `resolver/compile.rs`: `NO_PROXY` through `from_utf8_lossy`. Readable entries count,
  damaged ones are mostly skipped, a damaged wildcard is silently dead.
- `system/posix/kde.rs`, mode 4: the whole variable becomes one unreadable entry, so its
  readable entries are lost.
- `system/posix/gnome.rs`: one damaged string loses the whole list.
- `system/wininet.rs`: one unpaired surrogate fails the entire read, so every target is
  refused.
- `system/macos.rs`: only the damaged item is unreadable.

Five answers to one policy question. Owner: `Bypass`, with constructors from bytes and
from items, decoding per entry.

## CON-152 - "Can what is kept still be used, and for how long?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `resolver/store.rs`: `Reading { retention, ttl }`, tested in `settings_with`.
- `pac/script/cache.rs`: `Judged.retention`, tested in `entry` with TTLs from the cache.
- `pac/script/names.rs`: `Names::refresh`.

The first two are the same rule (failure class times budget, then age) over the same
`Flight`, written twice with two expressions of "never expires". `load_source` fills
`Judged.retention` with a placeholder `Keep`, and `Cache::evaluate` overwrites it.
Owner: `Flight`, storing `Lifetime::{Once, For(Duration), Always}` with the value, and
`fresh(now)`. The placeholder then has nowhere to live.

## CON-153 - "What does a failure say about its source?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Says` is the good central idea, but the mapping is spread:
`SettingsProgramFailure::says`, `FileFailure::says` and `NativeSettingsFailure::says` in
`error/`, `PacFailureCause::says` as an inherent method in `pac/script/load.rs` on a
type of `error/`, `cache_settings_error` in the resolver with a catch-all (BUG-110), and
`WorkerFailure`, which has no `says` and is repeated as `Says::Here` in each. Owner:
`error/`, one total method per type including `Error`.

## CON-154 - "How is this failure told to the diagnostics?"

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`error/stage.rs` plus `connector/report.rs` (exhaustive, good), `resolver/news.rs`
(catch-all, BUG-109), the 30-line match inside `search` in
`pac/script/load/discovery.rs`, `pac::unreachable_cause`, and the `From` impls for
`Origin` and `Scheme`. Put the projections for discovery beside `stage.rs`, all without
wildcards.

## CON-155 - Who owns the fact that the network has changed?

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

Nothing owns it. `Resolver::invalidate_network` clears portable scripts only. Desktop
settings stay up to a minute, WinHTTP's session cache stays, and the method does not
exist on macOS or without `pac`, so an application needs its own `cfg` to call it.
There is no way to have the settings read again. There is also no watching: discovery
polls by age, and GSettings, System Configuration and the KDE files are never
subscribed to. One `Resolver::network_changed()`, present in every build, that expires
settings, scripts, names and the WinHTTP session, would be the owner, and a later
watcher would call the same.

## CON-156 - Which scheme does a slot of the system's settings mean?

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`SystemSettings::set_endpoint` (`RouteSlot::Ftp => "http"`) and
`Scheme::from_vocabulary` (`(WinInet, "ftp") => Http`). They agree today. Resolved by this entry.

`SystemSettings::set_endpoint` turns a `RouteSlot` into `"http"`, `"https"` or
`"socks"`, then `Scheme::from_vocabulary(..).expect(..)` turns that into a `Scheme`.
`wininet.rs` does the same from its `PROTOCOLS` strings with its own `expect`, and
`cfnetwork.rs` makes a word from a CFNetwork constant. What is wanted is
`fn default_scheme(vendor, RouteSlot) -> Scheme`, total, with no `expect`.
`from_vocabulary` should parse only words that a person or a script wrote.

## CON-157 - Limits and settings of proxy discovery that are stated twice

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `tuning.rs` claims the fixed limits, yet `work.rs` has 256 callers for a resolver,
  4096 for the process and 120 seconds of waiting as literals in code and tests. The
  test `guide_proxy_resource_limits` cannot see them.
- `ConfigError::fmt` maps `Fallback` to `"all"`, which `RouteSlot::explicit` already
  returns.
- `PacScript::with_date_sources` and `PacInputs::dates` are two ways to give the same
  thing, and `Runtime` stores `dates` and `resolver` beside the `tuning.inputs` they
  came from. `probe` is read from the tuning instead.

## CON-158 - Which login does this proxy get, and does it need a turn?

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

Every one of these asks some form of it, by its own combination of `is_socks`, `has_custom_authorization`, `has_credentials` and `provider.is_some`:

- `Proxy::has_custom_authorization` and `auth::provider_for`
- `LoginIdentity::configured`, and the check after it in `provider_for`
- `logins::remembered`: is anything remembered (no for a custom header, no for SOCKS 4)
- `connector::needs_password_gate`, called in `via_proxy` (twice) and in `check`
- `forward::Mode::tunnels`: a provider forces a tunnel
- `Attempt::initial`: header, then provider, then known nonce, then Basic, then nothing
- `Attempt::judge`: the same precedence on the way back
- `Plan::identity`, `Plan::disclosed`, `Active::configured`, `Active::disclosed`
- `Handshake::holds_secret`, `needs_credentials`, `sends_credentials`: per protocol
- `Socks5::new`: offer a password or not

They agree today as far as I can see, and comments keep them so ("Keep this guard before select()", "Admission and the handshake must agree"). `Choice`, a `OnceLock` around the provider's answer, is the right idea for one of the inputs. Extend it to the whole decision:

```rust
enum LoginRoute {
    Nothing,
    Socks4User,                       // private, never judged
    Password(Turn),                   // Basic, Digest, SOCKS 5
    CallerHeader,                     // private, never judged
    Provider { selected, identity },
}
```

It is resolved once per candidate and handed to the ordering, admission, the handshake and `check`. Owner: `auth`.

## CON-159 - `check` predicts the search by a second implementation

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`ProxyConnector::check` computes the reader, the order, the rule that "a refusal leaves those that come before in the list", and the password gate. `Search` with `Policy::stop_at` implements the same rules. The comment "As in `open`" is the only link. It has drifted in scope at least: `check` always assumes tunnels (`|_, _| true`), while the same connector under `HttpConnector::forward_http` orders forwarding proxies differently, and it does not apply the connector's timeout to the lookup.

Owner: `Policy`. It needs no clock or socket, so `check` can drive it with a stub that answers "would fail with a remembered refusal" or "could go on", and stop at the first that could.

## CON-160 - How much time do the remaining routes get after a verdict?

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Policy::allocate` uses `limit.share(now, self.count)` for a route that begins under a verdict. `Search::end_early` uses `Share::at(end, now, self.routes.len())` for those that already run, "and has as much time" says the comment. `count` is `routes.len()` by construction. Let `Policy::stop_at(now)` return the share and keep it for `allocate`.

`ProxyConnector::reader` divides the time by the number of routes as well, to choose an evidence class. That is another question with the same formula, and is documented so.

## CON-161 - Is it too late for this step of a proxy route?

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Waiting::beyond` is compared with the time left in five places with two rules:

- `is_late`, `admit`, `begun`: late if `left <= beyond`, so with `beyond == 0` also late when nothing is left
- `here`, `peer`: late only if `beyond != 0 && left <= beyond`

The second rule is deliberate for a dial that has judged its own time, and for "answered" arriving late (the table in `what_begins_too_late_is_no_evidence` fixes it). But it means that whether a late answer changes the evidence depends on whether some other route has failed for good. Name both: `Waiting::may_begin(left)` and `Waiting::still_counts(left)`, each written once.

## CON-162 - Which limit on a proxy connection is first?

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Cutoff::cap` in `straumr-time` decides it, ties included. `ProxyConnector::lookup_budget` decides it again (`own.end() <= outer.end()`), because it needs the uncapped end too. `cap` should return both ends, or accept an already computed `Cutoff`. Two tests in `connector.rs` hold the two in step.

## CON-163 - What broke a TLS stream to the proxy?

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `connector/proxy_tls.rs::fault`: certificate, transport or handshake, by the `Wire` mark and `Truncated`
- `connector/leg.rs::broken`: after the handshake, `ProxyTls { Handshake }` or `Io`
- `straumr_http::TlsFailure::new`, called from `http_error`: certificate or not, from the source and not from `fault`
- `straumr_tls::failure_cause`, for the event: `Tls`, `Transport`, `Closed`

`straumr-tls` has already done this work in `StreamFailure::of` and `transport_error`. The `Wire` wrapper exists to prove that an error came from the socket, which the TLS stream itself knows best. If `straumr-tls` returned that origin as a type from a failed `open`, then `Wire`, `fault` and `broken` could go, and `ProxyTlsFault` could be computed once.

## CON-164 - Is the connection below plain or TLS?

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`http.rs::transport` maps `is_tls()` to `Hop` twice. `Inner::hop()` is the owner. Small, but it decides `tls_peer` and so whom a later TLS error is blamed on.

## CON-165 - What does this operation change, and what is its receipt?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

The `operations!` table in `proto/operation.rs` owns name, header, reply kind and constructor. Whether
an operation changes something, and what is remembered about it, is answered by hand in:

- `change::Mutation` (13 variants), `Mutation::operation` and `Mutation::path`,
- `client/prepared.rs`, one constructor per operation that pairs a call with a receipt,
- `Client::refusal`, which lists the four operations with two operands,
- `Display for Mutation`, which lists three of them,
- `Entry::history`, which lists what each variant retains,
- `OPS` in `tests/suite/changes.rs`, a copy of the list of mutating operations.

Two of these already differ. `refusal` treats `Symlink` as having two operands and attaches the
mutation so that the error can show both, but `Display for Mutation` prints no target for it. A
refused symlink reads `symlink /link: ...` without the second operand that was kept for that
purpose.

The pairing is also not enforced. `Client::call(calls::remove(path))` compiles, and sends a change
that no ledger knows. Uploads do send writes past the ledger on purpose, with the checkpoint as
the account, and nothing in the types tells the two apart.

Proposal: add an effect column to the table (`Reads` or `Changes`), and type `Call` by it.
`Client::call` takes only reading calls. A changing call can only be admitted with an account:
ledger, checkpoint or atomic upload. Generate `Mutation::operation`, the operand list and the
`Prepared` constructors from the table, or derive the receipt from `Request` with one
`fn receipt(&Request, &Paths) -> Mutation`. `OPS` becomes a filter over `Op::ALL`.

## CON-166 - Does anybody have to hear of this close?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

"A close matters only if the file was open for writing" is decided in:

- `Client::begin_close`: `writes()` selects `Report` or `Internal`.
- `Client::release`: `file.writes` selects a ledger entry or `Session::close_abandoned`.
- `Changes::file_dropped`: with an ended session, `writes` selects `NotSent` or nothing.
- `Entry::is_listed`: `Purpose::DroppedFile { writes }`, once more, together with the fate.
- `Changes::end_queued` and `Changes::resolve`, which remove entries by combinations of the above.

They agree. The rule should be a constructor, `Entry::close(file, why)`, the only way to make a
close entry. `release` would also stop using two mechanisms for the same thing: today a read-only
transient goes through the session's cleanup reserve and a dropped read-only `RemoteFile` goes
through the ledger and the ordinary slots.

## CON-167 - From `Fate` to `Outcome`

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`change::Fate` and `change::Outcome` differ by `Outcome::Stopped` only. The conversion is written
three times: `Entry::outcome`, `Entry::into_report` (the refused arm again, to move instead of
clone) and `Client::move_on` in `atomic.rs`. The third knows nothing of `Stopped`, which is right
today. Give `Fate` one `into_outcome(self, progress: Option<WriteProgress>)`.

## CON-168 - Why did the SFTP session end?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `client::end_reason(&Error) -> SftpEnd`.
- `driver::Opening::ready`, with its own reduced `match` for `TimedOut` and "everything else is
  `Local`".
- `Connection::report_end` and `Opening::drop`, two "report once" mechanisms with a handover between
  them (`Opening.reason = None`, `Connection.reported`).
- `Client::abort`, which works out the reason again for an opening that was given up, by calling
  `opening_error` a second time.
- `Client::end_with`, which maps `End::Waiting` to `Transport`, as `abort` also does.

They agree for the errors that can reach each. A new variant that ends a setup, for example a
host key failure found before the spawn, would be right in one and `Local` in the other. One
`Attempt`, or the lifecycle of STR-307, should report on its one terminal transition.

## CON-169 - Which limit of an SFTP session ran out?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Client::bounded_deadline` returns a `Bound { until, winner }` and always names
`Expired::Idle(self.options.idle_timeout)` as the phase's limit. It is also used for the shutdown
timeout and for the last words timeout, where that name is wrong and the caller drops it. While
opening, `step_watched` says `Expired::Deadline`, and `Client::opening_error` rewrites every
`TimedOut` to `Expired::Connect`. The drivers' `connect_expired` builds the same error a third way.
Let the phase own its limit: `Opening { until, timeout }` and `Running { idle_left }` each know
which `Expired` they produce. `opening_error` is then only about the login verdict.

## CON-170 - How large may a write be?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

The framing of WRITE is counted in four places:

- `Request::write_room`: `1 + 4 + frame_len(handle) + 8 + 4`.
- `limits::WRITE_FRAMING`: `MAX_CLOSE_FRAME + 8 + 4`, with the longest handle and the prefix.
- `limits::OVERHEAD`: 1024, from which `MAX_CHUNK` follows.
- `Request::encode_body`, the truth.

Constant assertions and the test `settings_session` hold them in step. The encoder could answer: a
`const fn` sum of the field sizes that both `encode_body`'s budget and the limits use. In the same
area, `Client::read_chunk` and `Client::write_ceiling` each decide what an unstated server limit
means (`unwrap_or(UNSTATED_LIMIT)`). The rule belongs in `LimitNegotiation::effective`, which now
returns a `Limits` full of `None` and leaves each reader to interpret that. A resolved
`TransferLimits`, computed once after the handshake, would replace `read_chunk`, `window` and most of
`write_ceiling`.

## CON-171 - Does this handle belong to this session?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Client::check_file` compares the `Weak` of `RemoteFile::dropped_files` with the client's `Arc`.
`Session::queue` compares the `SessionId` bound into the handle. Both return `ForeignHandle`. This
is not one answer confirmed twice: they use different identities. The first is needed only because
the check has to come before `begin_close` changes the permit count. Use `SessionId` in both, and
make the queue pointer what it is, a return address.

## CON-172 - How many files are open?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Client::issued` is a counter kept by hand: plus one in `open`, minus one in `begin_close`, minus
`dropped.len()` in `adopt_dropped_files`. `RemoteFile::dropped_files: Option<Weak<..>>` is set to
`None` to say "already accounted for". A permit owned by `RemoteFile`, moved into `DroppedFile` and
released when the close is adopted, replaces the counter, the `Option` and the subtraction.

## CON-173 - What is a finished `Failure`, and in what order is it taken?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Pipes::known_failure` in both drivers has the same steps: observe the process, freeze its last
words, take the driver's own failure, order the two with `PipeFailure::first`, stop, and record the
stop failure. The order matters ("before stopping, which can make the threads fail as well"), and
only one of the two says so. `stop` also has the same shape twice: retire, look at the
disposition, relinquish or kill. The first-failure rule differs too: blocking compares
`PipeFailure::precedes`, Tokio uses `get_or_insert`. Put a `ProcessLink` in `process.rs` that owns
the child, the shared state and the reaper lease, with `last_words(own: Option<PipeFailure>)`. The
drivers would supply only `try_wait` access and how to wake.

The setup sequences (spawn, take three pipes, check that `collects` matches stderr, make the
"pipe missing" errors) are parallel in the same way.

## CON-174 - Is the child gone, and when do we look again?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

This question crosses crates:

| Site | Wait | Interrupted | `ECHILD` |
|---|---|---|---|
| `straumr_diagnostics::process` (reaper) | 1 ms doubling to 1 s | look again later | ownership lost |
| `process::observe`, `process::retire` here | pidfd, `SIGCHLD`, 1 to 50 ms | look again | `Relinquish`, then dropped |
| `crates/straumr-proxy/src/system/process.rs`, `supervise` | own backoff | `Failure::Wait`, an error | `Failure::Reaped` |

The proxy's treatment of an interrupted `try_wait` differs from the other two. Within SFTP,
`Disposition::Relinquish` repeats what `Reaper::stop` finds out by itself, so that a loss is told
only once. A `Supervised` child in `straumr-diagnostics` that remembers its last observation would
answer all of this in one place. See STR-309.

## CON-175 - What does a local path mean?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `local::Place::new`: relative to the current directory. On Unix it joins without
  `std::path::absolute`, to keep `file/.`. An empty path is `NotFound`.
- `ssh/resolution.rs`, `Paths::resolve`: `std::path::absolute`, then adds a slash back for `/.`. An
  empty path reaches `absolute` and becomes `Unresolved`. A Windows drive-relative path is refused.
- `LocalPath::under`: joins and checks `is_absolute`. An empty path is `InvalidInput`.
- `local::Gate::of`: `std::path::absolute` as the key.

The `/.` rule is implemented twice in two ways. On Windows, `Place::new` takes a drive-relative path
that both others refuse. The reason for the separation (templates and transfers resolve at different
times) concerns the base directory and not the rule. One `Anchored` path type with
`resolve(base, name)`, used by all four, would settle it. `LocalPath` is also only half a type: the
transfer methods take `impl AsRef<Path>`, so what it proves is dropped at the call and `Place::new`
resolves again.

## CON-176 - What if a reply cannot be allocated?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

A listing that does not fit in memory is `Error::LimitExceeded(Limit::Collection(path))`.
`Sftp::read` that does not fit is `Error::Local { operation: WriteSink, .. }` with `OutOfMemory`,
although the caller gave no sink. `read` should be a client operation of its own rather than a
`Collection` sink assembled in the `shared_methods!` macro.

## CON-177 - Where is the atomic upload? Step and phase both say

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

See STR-308. `change::Step::{Open, Commit, Remove}` in the ledger and `atomic::Phase::{Opening, Owned,
Committing, Removing}` in the client are two copies of where the upload is. They are kept in step by
calling `ask_step(..)` and then `set_phase(..)` at three places.

## CON-178 - "What failed, and in which order?" when stopping a process (held in step by a test)

*Hunter `foundation`; paths relative to `crates/`.*

`Stopped::first_failure` (`process.rs`) and the `errors` array at the end of `Desk::stop`
(`observation.rs`) both derive the sequence reap, kill, reap from the same `Stopped` value. The test helper
`stop` in `process.rs` asserts `ops.first() == stopped.first_failure()`. That is two copies and a
check that catches drift in the first element only. Give `Stopped` one
`failures(&self) -> impl Iterator<Item = (ProcessStopOp, &io::Error)>`. The events iterate it and
`first_failure` is its first item.

## CON-179 - Which step of setting up a socket failed?

*Hunter `foundation`; paths relative to `crates/`.*

`straumr_time::sockets::{Stage, OptionName, SetupError}` and
`straumr_diagnostics::SocketOperation` with `straumr-http`'s `Step` are two vocabularies for one
question. They overlap in `Nonblocking`, `NoDelay`, `Keepalive`. Only the second reaches an
operator or a caller: `DialError::socket_failure()` is typed. `SetupError` is read by nobody outside
its own crate's tests, so an accepted connection whose option was refused is a bare `ErrorKind` in
`ServerFailed`.

There is a trap as well: `SetupError` hides `raw_os_error()`, and `tcp::exhausted` and
`tcp::no_family` go by that. An `ENOBUFS` from a wrapped setter is not "exhausted". `straumr-http`
classifies before it wraps, so this is latent. `straumr-http` had to write its own
`raw_os_error` that looks through `Step`. One `SocketFailure { operation, cause }` in the socket
crate, with `raw_os_error`, `is_exhausted` and `is_no_family` as methods that look through it.

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

**Which socket setup step failed?** `straumr_time::sockets::{Stage, OptionName, SetupError}` (server) and `socket/failure.rs::Step` with `SocketOperation` (client) are two vocabularies for one thing.

## CON-180 - "What is dropped when a queue of reports is full?"

*Hunter `foundation`; paths relative to `crates/`.*

Four bounded queues, four policies and four events:

- `gather::PendingEvents`: 256, later debug events go, the last warning is kept, `ReportsOmitted { count }`.
- `process::Mail`: 256, the oldest goes, whatever its level, `ProcessReportsDropped { .. }` with three counters.
- `straumr-ws` `reports::deferred`: `REPORTS_KEPT`, everything later goes, warnings included,
  `WsReportsOmitted { debug, warnings }`.
- the server's event channel: the newest goes, told at powers of two, `ServerEventsDropped { total }`.

An operator cannot conclude the same thing from "omitted" twice. The WebSocket one is a
second implementation of `gather` ("do not call the observer now, tell later"), and only `gather`'s
is composable with `carry`. One bounded event queue in the diagnostics crate, with one stated rule
(keep the first N, and the most severe of the rest) and one event with a `source` field.
`Mail::push` also has `unreachable!("only process observations enter the mailbox")`, because its
queue is of `Event`, where a private two-variant enum would make that true.

## CON-181 - "Is there a place left?"

*Hunter `foundation`; paths relative to `crates/`.*

`diagnostics::process::Capacity` is a general try-only limit. It is used by `straumr-sftp` for its 1024
worker threads (`driver/blocking.rs`), which has nothing to do with processes, and by the proxy
for helpers. The proxy also has `Callers` in `work.rs`, two hand-written `try_update` counters with literal
limits 256 and 4096, `async_lock::Semaphore` for the readers with the same count as `HELPERS`, and
`Free`. Others are in `straumr-server/src/web/sync.rs` and `straumr-tls/src/stream/crew/workers.rs`.
The queueing limiters are truly different. The try-only ones are one thing: put `Capacity` into
`straumr-base` with the typed refusal of BUG-138.

## CON-182 - Smaller decisions of the foundation with two owners

*Hunter `foundation`; paths relative to `crates/`.*

- **Unique numbers.** `diagnostics::allocate`, `Identity::number` in `lock.rs`, `BodyIdentities`
  in `straumr-http-core/src/body.rs` and `Stamp` in `straumr-http/src/session/order.rs` each decide what happens when 64
  bits run out: panic, abort, panic, panic. `straumr-time` depends on the diagnostics crate for
  `allocate` in `Operation::within`, which is not a diagnostic. It belongs in `straumr-base`.
- **The spelling of certificate faults.** `CertificateFault::names` writes out
  `"EmptyAltName.Dns"` and all of `GeneralNameForm` and `SctField` again, although
  `GeneralNameForm::name` and `SctField::name` return the same strings a hundred lines up. Use
  `(None, form.name())`. `TextName` is spelled in three places.
- **How a poll cadence grows.** `Backoff` in `straumr-time` has three users. The process reaper has
  its own `Policy { first, growth, ceiling }` and doubling, since it cannot depend on that crate.

## CON-183 - Numbers in the documentation are copies, held in step by tests that read text

*Hunter `test-kit`; paths relative to `crates/`.*

`family-tests/tests/settings.rs` (over a thousand lines) holds prose to code. So do tests inside the
crates, partly over the same lines of the same file:

| Table or claim | In the family test | In the crate |
|---|---|---|
| HTTP/2 settings table | second table of `guide_http_core` | `published_http2_settings_follow_the_effective_configuration` in `straumr-http-core/src/h2/conn/mod.rs`, **the same table row by row**, with its own `bytes` |
| `straumr-http` timeouts | `guide_http` | `settings_tables` in `straumr-http/src/client/defaults.rs` |
| `straumr-sftp` timeouts | `guide_sftp` | `settings_session` in `straumr-sftp/src/limits.rs` |
| proxy limits | `guide_proxy_limits` | `guide_proxy_resource_limits` in `straumr-proxy/src/tuning.rs` |

There are three renderers of byte counts, and they disagree: the client's writes "bytes" with
grouped digits and knows GiB, the other two write "B" and stop at MiB.

**The last row is a real gap.** `tuning.rs` compares constants with literals
(`assert_eq!(pac::SCRIPT_WORKERS, 64)`), and the family test looks for literals in prose ("64 script
workers with 16 MiB of stack each"). Neither ties one to the other. Change the constant and its own
test fails. Correct the literal there and everything is green, while the documents still say 64. The
neighbouring `settings_discovery_budgets` does it properly, by formatting the constant into the
phrase.

`guide_server` has the same hole on a smaller scale. `let workers = 256` stands for
`DEFAULT_MAX_WORKERS` and `SHARED_WORKERS`, which are private, so the test compares the guide with
its own number. The "1 day" rows are typed too, though next to an assertion on `MAX_WAIT`.

**Owner.** Each crate declares its settings once as data: name, value with unit, what it means.
`straumr-http/src/client/defaults/inventory` is already such a list. One renderer writes the tables
into marked regions of the guide, and one check compares. Private limits belong in the same
inventory. The copies then disappear, which is better than a test between them. As a first step,
move every "guide" test into the crate that owns the constants and share one `docs` module (table
reader, renderers, `contains_once`) from the kit.

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

The code, the rustdoc of each field and a table in the documentation state each default.
`client/defaults.rs` and `client/defaults/inventory.rs` parse the Rust source and the document and
compare them. The inventory is a fourth list, and it names every field again. Constants outside
the inventory have no such check: `LimitKind::DecoderWindow` says "exceeds 16 MiB" where the owner
is `ZSTD_WINDOW_LOG`, and the existing test for that constant compares it with the readme only.
`LimitKind::ResponseLine` says "8 KiB each", which is a constant of the core. The defaults of
`ReaderService` (64 and 1,024) are literals in `body.rs` and documented nowhere.

The `limits!` macro already has the field, the unit, the identifier and the default in one place.
Let it emit `#[doc = ...]` for the default as well, and put the rest of `Config` through the same
table. Then the rustdoc cannot drift and the inventory is generated. The one test that is left
renders the document's table.

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`tuning.rs::guide_proxy_resource_limits` repeats constants as literals, and `settings_discovery_budgets` greps the guide for them. `crates/straumr-family-tests/tests/settings.rs` has its own copy of `CONNECT_MARGIN`. The rustdoc in `connector.rs` writes out "9 seconds", "4 by default", "1.5 seconds" and "60 seconds" with no check at all. Link to public constants, or to `ConnectorSettings::default()`, instead of writing the numbers down.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`published_limits_match_the_engines` (`limits.rs`) includes source files and Markdown as strings and
looks for phrases such as "queue past 4 MiB". It pins only some. Of the numbers in the documentation of
`TlsLimit`, it checks 4 MiB of plaintext but not 64 KiB for the ClientHello, 64 KiB for version
selection, 64 extensions, 128 KiB, 8 KiB, 1024 messages, 32 empty records, 64 updates or 1 MiB. The
messages of `RecordRule::PlaintextLength` and `InnerPlaintextLength` have their numbers typed in, which
the test does check, and so have those of `ExporterFault`, which it does not. Generate the text from the constants (CON-062).

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `Fault::SerialTooLong`, `SerialTooWide` and `CrlNumberTooWide` spell out 20 octets and 159 bits. The test
  `serial_diagnostics_match_the_wire_limits` compares them with the constants.
- `RequestNonceLength` and `ResponseNonceLength` spell out 32, 1 and 128, which are constants in `ocsp.rs`.
  `KeyUsageLength` spells out two octets, which `KeyUsageBits::width` computes. I saw no test for these.

`described!` supports variants with fields, so the number can be one.

## CON-184 - "Which crates are the test kit?"

*Hunter `test-kit`; paths relative to `crates/`.*

About a dozen lint rules in `brokkr.toml` exclude test crates by listing `straumr-family-tests`,
`straumr-test-support`, `straumr-test-tls` and `straumr-test-wait` (`wipe-owner`,
`thread-start-owner`, `process-kill-owner`, `panic-stop-owner`, `waker-owner`, `lock-owner`,
`lock-rank`, `checked-clock`, `real-clock-read`, `one-way-off`, `clock-owner`,
`unit-tests-no-sleep`). `tests-no-sleep` lists the same four as included.

They already disagree with the tree: **`straumr-test-http1` and `straumr-test-ws` are in none of
them**, so they are held to production rules and not to the rule for tests. It shows no error only
because those crates have no threads, clocks or locks yet. `test-clock-owner` and `real-clock-wait`
draw yet other lines.

**Owner:** the directory. See STR-334.

## CON-185 - "What gives a test a process of its own?"

*Hunter `test-kit`; paths relative to `crates/`.*

Three answers are in use, for the same reason (observer, rlimit, allocator, environment):

1. A test binary with one test, by comment: `close_timeout.rs`, `straumr-http/tests/dials.rs`,
   `established.rs`, `retired.rs`, `straumr-proxy/tests/purpose.rs`,
   `straumr-server/tests/no_threads.rs`, and others.
2. `child::isolated` within a binary.
3. Both at once: `entropy.rs`, `no_descriptors.rs`, `wiped_credentials.rs`.

In the first form a second test in the file breaks the first at random, and only a comment warns.
In the third, the separate binary buys nothing for the test that is isolated. The CI runs nextest,
which gives a process per test, so what breaks under one runner can pass under the other.

**Owner:** `child::isolated`, always. The binaries can then be merged, which removes link time and
the `#[expect(dead_code)]` that each partial use of a shared module needs. Only `#[global_allocator]`
truly needs its own binary, so `freed` and `counting` tests stay apart.

## CON-186 - "Which threads are ours, and what are they called?"

*Hunter `test-kit`; paths relative to `crates/`.*

`straumr_diagnostics::ThreadRole` owns the names, with `name()` public and `PREFIX` private.
`straumr-test-support/src/roles.rs` has a second `ThreadRole` with three spelled-out names. More
literals:

- `"straumr-offload"` in `family-tests/tests/dialling.rs` and `straumr-http/src/tls/roots.rs`
- `"straumr-aside"` in `straumr-proxy/src/pac/script/names/tests.rs`
- `"straumr-lookup"` in `straumr-proxy/src/work.rs`
- `"straumr-http-"`, `"straumr-read"` and `"straumr-stderr"` in `devtools/bench`

Counting by `/proc/self/task/*/comm` is written twice, in `roles.rs` and in the bench's `procfs.rs`.

A renamed role makes `count()` return 0 and `current()` false. Tests that wait for "none left" would
pass. The module says each use must also observe a live thread, but nothing enforces it.

The copy is not needed: `test-support` depends on `straumr-time`, which already depends on
`straumr-diagnostics`. Only the `observer` *feature* has to stay optional, not the crate. Make
`ThreadRole::thread_name()` public in diagnostics, delete the second enum, and leave one function,
`live_threads(ThreadRole)`, in the kit.

## CON-187 - "How is a child process bounded, reaped and heard?"

*Hunter `test-kit`; paths relative to `crates/`.*

- `test-wait/src/child.rs`, `supervise`: `patience()`, keeps the last 128 KiB, drains to the end.
- `straumr-server/tests/tls/interop.rs`, `RunningPeer` and `exchange`: refuses above 1 MiB, counts
  the pipe readers in the deadline.
- `family-tests/tests/signals.rs`, `Reap` and `Reader::said`: 8 KiB, reads only after the exit. It
  also starts a hidden `#[ignore]` test with a command line of its own instead of `child::command`,
  so a rename of `the_child_reads` shows as "test peer did not connect".
- `devtools/bench/src/process.rs`, `Process`: kills on drop, records of 16 KiB.
- `devtools/fuzz-engine/src/watchdog.rs`: has its own reason, a checkpoint per input.

What is missing in the kit is a long-lived child with stdin, bounded output and a certain reap.
`supervise` only offers run-to-the-end, and its `steps` are a special case of a conversation. A
`child::Running` with `say`, `line`, `signal` and `finish` would serve signals, node and OpenSSL
peers and the bench, with one policy for caps and kills. If a descendant keeps a pipe open,
`supervise` currently fails with "waited for the end of child stdout". It should name the descendant
as the likely cause.

## CON-188 - "When are test certificates valid, and what time is it?"

*Hunter `test-kit`; paths relative to `crates/`.*

- `validity()` over the fixture dates exists three times: `straumr-test-tls`,
  `straumr-tls/src/test_dates.rs`, `straumr-tls/tests/support/dates.rs`. The unit-test copy is
  forced, since it needs the types of the crate under test. The integration-test copy is not:
  `straumr-http-core` and `straumr-ws` use `test-http1` and `test-ws` from their integration tests in
  just this way. `straumr-tls/tests` can use `straumr-test-tls`, and its `support::identity` belongs
  there too.
- "An ordinary moment within the fixture dates" has two answers: `CHECK_AT`, early 2026, and
  `HandClock::DATE`, the middle of the interval, about 2036.
- Family and server tests take certificates from `straumr_server::tls::Identity::self_signed`, which
  goes by the real clock (backdated a day, valid for 365 days). `ServerCertificate` uses the fixture
  dates. A default `HandClock` calendar is ten years past the first kind. That works only as long as
  no test combines them.

One `TestTime` should give the certificate dates and the clock that goes with them. The family tests
should use `ServerCertificate` unless `Identity::self_signed` itself is the subject.

## CON-189 - "What does an SFTP server say?"

*Hunter `test-kit`; paths relative to `crates/`.*

The version reply is spelled out in `sftp_contract.rs`, `interrupted.rs`, `sftp_peer.rs`'s test,
`straumr-sftp/tests/diagnostics.rs`, shell scripts, and several unit tests. Copies of nine fixed
protocol bytes are harmless. The framing decision is not: `straumr-sftp`'s `Seen::parse` accepts
messages up to `MAX_PACKET` (256 KiB), and `sftp_peer.rs` accepts up to 1 MiB with bare numbers for
the kinds. A client that sends more than the protocol limit fails one suite and passes the other.

The cause is a dependency edge. `sftp_peer` is a `[[bin]]`, and `straumr-family-tests` has only
`[dev-dependencies]`, which a binary cannot use. The crate is unpublished, so they can be normal
dependencies, and the peer can use `straumr_sftp::proto`.

## CON-190 - Enums that are mirrored into the diagnostics and compared by a parser of source text

*Hunter `test-kit`; paths relative to `crates/`.*

**Two enums held in step by reading their source.** `diagnostic_names.rs` parses Rust text to show
that `ConnectStage` and `HttpDialStage`, `LimitKind` and `HttpLimit`, `TlsLimit` and
`TlsFailureLimit` have the same names. That is the test-between-copies case. Generate both from
one macro table in `straumr-diagnostics`, or re-export one enum. Then delete the test, which also
breaks on formatting.

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`LimitKind` and `HttpLimit`, `ConnectStage` and `HttpDialStage` are pairs with identical variants
and hand-written maps between them. `straumr-family-tests/tests/diagnostic_names.rs` reads both
source files as text, splits at `pub enum`, and compares. That is two copies held in step by a test.

The test does not cover the other mirrors: `DecodeError` and `HttpDecodeRejection`,
`ContentCoding`, `DecoderKind` and `HttpCoding`, `Protocol`, `HttpProtocol` and
`HttpRetiredProtocol`.

`straumr-http` already depends on `straumr-diagnostics`. Define `ConnectStage` and `LimitKind`
once, there, and re-export them from the client. The rustdoc naming each setting moves along. The
coding wants one enum that `straumr-diagnostics` can take without depending on the grammar crate.
If that edge is unwanted, generate both from one macro.

## CON-191 - Which variables of the environment name a proxy?

*Hunter `test-kit`; paths relative to `crates/`.*

**`PROXY_VARIABLES`** repeats `RouteSlot::variable()` and is held equal by a test in
`straumr-proxy/src/target.rs`. `proxy_child` is used by the proxy and family tests alone, so it can
live above `straumr-proxy` and ask it.

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`straumr_test_support::PROXY_VARIABLES` repeats the names of `slots!`, `NO_PROXY` and
`REQUEST_METHOD`. `isolated_tests_clear_every_route_variable` compares them. The
crate edge forces a copy, but the proxy crate could export the list for tests.

## CON-192 - Who reads the patience of the tests, and which times follow it?

*Hunter `test-kit`; paths relative to `crates/`.*

- **`patience`** is parsed in Rust and again by a regular expression in `scripts/check_workspace.py`.
  They agree now. The script could run the one test that reads it.
- **`patience()` against own times.** Several proxy tests keep `CONNECT_TIME = 10 s` for connectors
  on the system's clock and server tests have `PROMPT = 5 s`. `PROMPT` is documented and
  deliberate. A real-time connect limit equal to the default patience is not adjustable on a slow
  machine, where only the patience is raised.

## CON-193 - How does a test hear the events of the whole process?

*Hunter `test-kit`; paths relative to `crates/`.*

**Process-wide event capture.** Some fifteen test files write
`static EVENTS: Mutex<Vec<Event>>` with `set_observer`, and each decides anew about a cap, about
filters and about how the list is taken. `entropy.rs` caps at 32, most have none. The kit has only
the per-thread `observed`. Add `observe_process()`, used within `isolated`.

## CON-194 - Is a reallocation an allocation?

*Hunter `test-kit`; paths relative to `crates/`.*

**Allocation counting** exists as `Counting`, `Heap` and the bench's `Counting`, with three
definitions of what a reallocation is: an allocation in the first two, its own count in the bench.
Numbers from tests and benches cannot be compared.

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`alloc.rs` and `straumr-test-support/src/counting.rs` are two counting allocators. They answer different questions (all threads and size classes against one thread), so this is a duplicate of code and
not of a decision. Leave it, but use one definition of whether a reallocation is an allocation: `counting.rs` counts it as one, `alloc.rs` does not. Figures from tests and benches with the
same name do not agree.

## CON-195 - Is an unreadable `/proc` a broken host or a reason to skip?

*Hunter `test-kit`; paths relative to `crates/`.*

**`ThreadRole::count` skips** instead of failing if `/proc` cannot be read. On Linux that is
a broken host, which elsewhere (`lacking`) fails the test. Two policies for one question.

## CON-196 - How is a scratch directory named?

*Hunter `test-kit`; paths relative to `crates/`.*

**`Scratch` in the fuzz watchdog.** `devtools/fuzz-engine/src/watchdog.rs` builds unique names from
the process ID and the time, where the kit has a counter and exclusive creation. Harmless, but the
same question.

## CON-197 - "When is this taken for work without an end?"

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

| Site | Answer |
|---|---|
| `bodies.rs` | 1,000,000 looks at the clock, and 1,000,000 polls |
| `server.rs` | 400,000 polls, answers made plain after 20,000, no wait past 48 h |
| `forms.rs::arrive` | not woken is a failure; no limit if it is woken forever |
| `tls_stream` | `Script::calls()`, worked out from the script |
| `tls_tunnel.rs` | 200,000 steps |
| `fuzz-ws` `drivers.rs` | 200,000 loops, twice as a literal |
| `fuzz-ws` `line.rs` | 200,000 calls |
| `fuzz-ws` `losses.rs` | 10,000 turns, 10,000 records |
| `pool.rs`, `pump.rs` | a paused Tokio sleep that wins the race |
| `proxy.rs` | 10,000 steps, **and then it passes** |
| `http2.rs`, `challenge.rs` | none, only the watchdog |

They disagree today (BUG-155). Where there is none, an endless loop shows after 5 seconds as a killed worker
without a stack trace. One owner in the harness: `Steps::new(n)` with a `tick()` that panics with a common
message, and one executor (STR-353) that has the rule "only polled when woken; asleep with nothing pending is a
hang".

## CON-198 - "How long may an input be?"

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`MAX_INPUT` is applied by `mutation.rs`. Files may have 16 MiB, on purpose. So these six cut again, each
by itself: `basic.rs` (one half of the target only), `fields.rs::lines`, `forms.rs`, `heads.rs::capped`,
`http1.rs::capped`, `server.rs::connection`. The rest do not.

The two `capped` have a second meaning. `http1.rs` says the reference parser does not model the default
byte budgets, and the cap keeps inputs below them. So the correctness of an oracle depends on a constant
for mutation speed in another crate. Raise `MAX_INPUT` past the smallest default budget and the
differential targets report false bugs. Nothing states the relation, not even a `const` assertion.

Owner: `Target::max_len`, enforced in `execution::execute` for every way an input can get there, with
seeds checked against it (BUG-154). The dependence on the budgets becomes an assertion next to the reference.

## CON-199 - Who states the longest fuzz run, the names of targets and the version of the rules?

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- `MAX_SECONDS = 120`: `cli.rs`, `fuzz_runner.py`, and as text in the help ("1-120"). The two constants
  are held together by a comparison in `inventory`, so this is a pair kept in step by a check. The engine
  already prints the value, so the runner could just take it. It also uses its copy to validate **old**
  rows of the log, so lowering the limit makes the history malformed.
- What a valid target name is: `target.rs::check_targets` and `fuzz_runner.py::valid_name`, both with the
  reserved words `minimise` and `replay`, which are a third time in the dispatch of `cli::main`. With real
  subcommands (`run NAME`), no name is reserved and the rule can go.
- The version `RULES = 3` and the file `rules`: two copies compared at run time. Read the file.

## CON-200 - The gzip envelope and its encoder, compiled in from the server's private source

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`gzip.rs` includes `crates/straumr-server/src/web/compress/deflate/mod.rs` by `#[path]`, and
`expected` rebuilds the envelope (the ten header bytes, CRC, length, order of calls) beside it. The
comment says what is wrong: "whoever gives the server another encoder, or the encoder another builder, has
to bring this along." The `huffman` target would go on testing a builder that nobody ships, and pass.

The encoder knows nothing of HTTP and has a clean interface (`push`, `flush`, `finish`, `reset`). It wants
to be a crate of its own, or a public module, which the server and the fuzzer both depend on. The policy
against making things public for a fuzz target is reasonable, but it is met better by a real boundary
than by a file path. `straumr-crypto` has a `bench` module for its instruments, so there is precedent for a
declared door.

## CON-201 - HTTP/2 framing on the test side

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

Writers and readers of frames, each on its own: `http2.rs::frame` (stream as `u8`), `server/h2.rs`
(`frame`, `built`, `resize`, `frames`), `pump.rs` (`Script::frame`, `streams`), two in `devtools/bench`,
and four in `crates/straumr-http/tests`. The code is small and that alone would not matter. What does is
that the frame numbers are named only in `server/h2.rs`, and privately. Its own neighbour `talk.rs` writes
`h2::built(8, 0, stream, ..)` and `h2::built(1, 5, ..)`. STR-352 has the home for it.

## CON-202 - Smaller decisions of the fuzzers with two owners

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

- `LONGEST_HELLO` in `tls_handshake.rs` stands for two limits of `straumr-tls` that happen to be equal:
  `MAX_CLIENT_HELLO` in `hear`, and `MAX_HS_PEEK` in `run` (`talk.undecided > LONGEST_HELLO`). If either
  moves, one use is wrong. Two constants.
- `path.rs::RUNGS = 10` and `reference.rs::INTERMEDIATES = 9` say the same thing. Derive the first.
- Whether output is lost, and who found out, is tracked by `Wire` (`lost`, `after_loss`) and again by
  `tls_stream::World`, `line.rs::Inner::call` and `server.rs::Line`, since `Wire` does not say it per
  call. `Answer` could carry it.
- When a side can go on: `Wire::next` mixes input and room, so `line.rs::Inner::next` takes `full` out of
  the wire, asks, and puts it back, and `server.rs` works the room out by comparing `full.until`. Give
  `Wire` a `next(Way)`.

## CON-203 - Which values and combinations a bench accepts

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Owners today: `integer/min/max/choices` in TOML, `validate()` in Lua, `Args::bounded`/`choice` and hand-written checks in Rust, and for
`ws-messages` `scripts/ws_workload.py`. `benches.toml` says so itself: "Keep parameter bounds and choices aligned with
devtools/bench/src ... A mismatch rejects a value at one boundary."

They already differ:

| Bench | Only in TOML or Lua | Only in Rust |
|---|---|---|
| `http-burst` | `pause-ms` <= 50000 | a pause of 800 to 1200 ms is refused (`callers.rs::UNDECIDED`). The script's comment mentions it, `validate` does not, so it fails only after build and start |
| `ws-blocking-idle` | `read-timeout`, `ping-interval` <= 600000; `interval` below half of `seconds` | |
| `tls-connect` | `wait-us` <= 1000000, `abandoned` <= 1024 | |
| `http-body` | `read` <= 1 MiB, `pause-us` <= 1 s, `peer-window` <= 16 MiB | |
| `http-cancel` | `complete` <= 1000, `lag` <= 100000 | |
| `http-callers`, `http-stale` | `size` <= 16 MiB, `after` <= 1000000 | |
| `signature`, `tls-bulk` | `threads` <= 256, `record-bytes` <= 16384 | |
| `server-bodies` | at most 4096 MiB held in all | |
| `tls-handshake` | identity must be `ecdsa-p256` | any ECDSA identity will do, P-384 included |
| `tls-negotiation` | all rules on private profiles and hybrid groups | checks only that the versions came out as asked |
| `tls-bulk` and others | `mldsa65` refused by five scripts, each in its own `validate` | |
| `http-*`, `server-*` | nothing: `--tls yes --identity mldsa65` passes validation and fails late | `http_client.rs::identity` refuses it |

Rules written twice, in agreement for now: `server-idle` (state/server/protocol/connections), `http-reply` (512 fields a batch),
`http-cancel` (25000, 65535, 1024), `server-connect`, `server-upload`, `http-callers`, `proxy-tunnel`, `tls-stream`, `ws-handshake`, all
of `sftp-*`.

What keeps them in step is weak. `bench_inventory.py::sftp_errors` looks for literal source text such as
`args.bounded("rtt-ms", 0, 1000)` and `chunk = tonumber(params.chunk) * plan.kib,`. It covers one family and breaks on formatting. The projection for `ws-messages` is the right idea with the wrong owner: Python holds rules as strings, turns `&&` into `and` by
replacement, and generates `ws/domain.rs` with `flow: &str, content: &str, side: &str`, so `Plan` turns its enums back into strings to have them
judged.

Single owner: STR-369.

## CON-204 - What `--driver tokio` means

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

The same word selects different things, and every family decides for itself:

| Family | `tokio` | other spellings |
|---|---|---|
| `http_client.rs` | multi-thread, 4 workers | `tokio-current` is one thread |
| `server/load.rs` | current-thread | `tokio-multi` is multi-thread |
| `server/idle.rs`, `http/reply.rs`, `sftp`, `ws/messages.rs`, `ws/handshake.rs` | current-thread | `tokio-split` |
| `tls_stream/data.rs` | none in memory; 2 workers over TCP | `futures-io` |
| `tls_stream/connect.rs` | up to 4 workers | `futures-io` |
| `proxy/tunnel.rs` | current-thread, and the parameter is `--api` | `async` |
| `ws/idle.rs` | all CPUs, no parameter | |

So `tokio` in `http-callers` is what `server-reply` calls `tokio-multi`. There are seven enums named `Driver` or `Kind`, and four
workloads that match on the raw string. Only the load benches and `ws-idle` report how many workers there were. Owner: one
`Runtime { Blocking, CurrentThread, MultiThread { workers } }` beside the crate-specific interface axis, one spelling, one constructor, always in the
record. Runs under the old spelling do not pair, so this goes with a version bump.

## CON-205 - What kind of key this is, and what it is called

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- `crypto/signature.rs::key_name` lowercases `Debug` output, unknown is `unknown`;
- `pki.rs::key_name` spells the names out, unknown is `other`;
- `crypto.rs::Identity::kind` says `ecdsa`, `rsa`, `mldsa`;
- `fixtures.rs::Kind::name` says `ecdsa`, `ecdsa-p384`, `rsa`, `rsa3072`, `mldsa65`, where `rsa` is 2048 and `ecdsa` P-256;
- directories, TOML keys, and tables in `signature.lua` (`SCHEMES`, also in `signature.rs::Kind::scheme`), `web-verify.lua` (`ISSUER_KEY`),
  `tls-negotiation.lua`, `cert-issue.lua`, `key-load.lua`.

They disagree now: `identity` in a record is `ecdsa` from `tls-bulk`, `tls-handshake` and `tls-key-exchange`, and `ecdsa-p256` from
`tls-negotiation`, for the same file. The first cannot tell `rsa2048` from `rsa3072` runs. `tls-stream`, `tls-connect`, `tls-idle`, `http-*` and
`server-*` do not say at all which key was used. Owner: `enum KeyKind` in the bench library, with name, scheme and fixture directory,
derived from the loaded key.

## CON-206 - Who may sign with a key, and how an identity is loaded

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Five loaders: `crypto.rs::Identity::load`, `tls_stream.rs::Party::load`, `http_client.rs::identity`, `pki/web.rs`,
`server/load/serving.rs::identity`. The question they each answer is "which keys may be a TLS identity here": the first takes ML-DSA, the
second to fourth refuse it, the last leaves it to `Identity::from_der`. The related question, whether the issuer's P-256 key is acceptable, is
answered in `manifest.rs` (`p256_issuers`, for CRL fixtures only), hard-coded in `pki.rs::chain_verify` and `pki/web.rs`, set in `crypto.rs`,
`negotiation.rs`, `tls_stream.rs`, and forgotten in BUG-167. Owner: `TlsFixture { root, leaf, key, client .. }` with `client_policy()` and
`server_policy()`, the only way to a config in a bench.

## CON-207 - When two in-memory sessions are done

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`crypto.rs::handshake` (until both are complete; the callers then add two more passes themselves in `tls_bulk`, or none in `tls_handshake`
and `tls_key_exchange`), `crypto/negotiation.rs::Exchange::run` (until neither has more to say), `tls_stream.rs::handshake` (the same, and then checks
completion), `pki/web.rs::Server::handshake` (until both are complete). So `tls-handshake` leaves whatever follows the handshake unsent and
uncounted, while `tls-negotiation` includes it. Both call the result a whole handshake, and both report allocations and time for one.
Whichever is meant should be decided once and named.

## CON-208 - How long until a peer counts as stuck

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`patience() * 6` (`http.rs`, `http_client.rs`, `proxy/peer.rs`, `ws/wire.rs`, `process.rs::Lines::rest`), `* 12` (`serving.rs`, `server/idle.rs`), `* 3`
(`http_client/peer.rs`, `callers.rs`, `sftp/sessions.rs`, `sftp/idle.rs`), `* 1` (`Process::finish`, `cancel.rs`), 60 s fixed (`server/load/client.rs::STUCK`),
90 s fixed (`ws/idle.rs`), 30 s fixed (`http/reply.rs`, `proxy/pac.rs`), 10 s fixed (`proxy/tunnel.rs`, `server/idle.rs::RETIRED`). The fixed ones ignore
`STRAUMR_TEST_PATIENCE`. A longer patience meant for a slow machine leaves the generator's 60 s watchdog in force. BUG-163 is the case where the guard is
applied to something that is not a step. Owner: `peer::Step { Start, Reply, Drain }` with a duration each, and "during the window" as a separate state
judged by progress.

## CON-209 - Whether a run is isolated, and by what

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Each workload calls `network::own` or `isolate::enter` at a place of its own choosing. There are two mechanisms for one question: an environment
variable with the old namespace id against `--map-current-user --keep-caps`, and an argument `--inside` against `--map-root-user`. Whether TCP
means isolation is decided per workload: `ws/messages.rs`, `ws/handshake.rs` and `tls_stream/data.rs` test `transport == "tcp"`. The evidence is the string
`linux_net` or `linux_net_mount`. A run that is not isolated says nothing, so an old record and one that needs no network look alike. Some workloads validate
after the re-exec (`http-body`, `http-callers`, `ws-handshake`), others before. Owner: an `Isolation` value on the registry entry, applied by the runner, always
reported (`none` too).

## CON-210 - Whether a thread has ended, and how `/proc/*/stat` is read

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`procfs.rs::task_file` says a task is gone if its directory is, and reports any other error. `server/idle.rs::switches` treats *every* failed read as "the
thread ended while we looked", so a permission or format problem silently shortens the list from which `voluntary_switches` and the thread counts
are made. `procfs::stat_ticks` and `switches` also split `stat` around the name in two different ways. `resident_kib` exists twice with different integer types
(`procfs.rs` `usize`, `server/load/stats.rs` `u64`), and `tls_stream/idle.rs::Resident` reads the same file a third way. Owner: `procfs::Task { id, started, ticks,
switches }` and one `Memory` sample.

## CON-211 - Facts of the crates copied into the benches

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Each of these is a decision of a measured crate, restated:

- compression from 256 bytes: `MIN_LENGTH` in `http-compress.lua`, while `http/compress.rs` reads `Compression::default().min_length`. The script calls it
  a rule both "work out each by itself". It is still a copy: a new default in the crate fails good runs in Lua only;
- 1 MiB connection window: `server/load/upload.rs::CONNECTION_WINDOW` and `server-upload.lua`;
- 128 workers: `server/load.rs::MAX_WORKERS`, a literal in `server-reply.lua`, `max = 128` in TOML three times;
- 100 streams (`MAX_STREAMS`, TOML three times); 256 remembered resets (`peer_h2.rs::RECORDS`), reset budgets in the prose of `http-cancel.lua`;
- pool retention of one second: `callers.rs::UNDECIDED` and `expected_dials`; the script notes that a change must be repeated in the instrument;
- 16 shared lookups (`proxy/open.rs::SHARED`), 9 s connector limit (`down.rs::MAX_DEADLINE_MS`), 3 s lookup (`settings.rs::MAX_LINGER_MS`);
- thread names as evidence: `straumr-http-`, `straumr-read`, `straumr-stderr`. `sftp/open.rs` says these are deliberately independent, and they
  are checked before use, so I would leave them.

Where the crate can expose the number (`Compression` already does), the instrument should read it and put it into the record as a `knob_`, as
`server-idle` does with `idle_buffer_bytes`; the script then compares against the record and holds no copy. This also survives `--commit` runs of
revisions with other values, which literals in a script do not.

## CON-212 - Fixture facts written in several places

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

- "few is 3 names, many is 100": `fixtures/web.rs` (twice), `manifest.json`, `web-verify.lua::DNS_NAMES`. The instrument is not told which was asked for and
  accepts either (`pki/web.rs`: `names != names_few && names != names_many`), so only the Lua constant notices the wrong leaf.
- a listing page has 100 names: `sftp/server.rs::PAGE` and `/ 100` in `sftp-list.lua`.
- the body `ok`, the `Content` pattern of 251 bytes in five variants, `x-bench-*` fields: duplicated code only, harmless.

## CON-213 - What is a valid reply

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Five hand-written readers judge HTTP/1.1 replies: `server/load/h1.rs`, `http/reply.rs::Client`, `server/idle/peer.rs`, and as origins `http_client/peer_h1.rs` and
`proxy/peer.rs`. They disagree on what they accept. `load/h1.rs` takes any case of a header name and refuses double framing; `http/reply.rs` wants the exact lower-case line;
`idle/peer.rs` looks for a substring and would not see a second `content-length`. Writing them apart from the crates is right (see BUG-172). Writing them apart from each
other is not. `crates/straumr-test-http1` already owns a reference parser for this purpose, and no bench uses it. The two HTTP/2 framings (`http_client/peer_h2.rs`,
`server/load/h2.rs`) and three HPACK string writers (`http/hpack.rs`, `http_client/heads.rs`, `load/h2.rs`, the last with BUG-174) are the same case: one small
independent `wire` module for peers.

## CON-214 - Who computes quantiles, and records latencies?

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

`common::rank` is one owner for the rank, which is good. Around it: per mille in `common`, percent in `tls_stream/connect.rs::percentile` and
`ws/peer.rs::percentiles` with a `* 10` each; exact vectors in `http_client`, `tls_stream` and `ws`, a histogram accurate to 1/64 in `server/load/stats.rs`; an empty
sample is left out in three of them and reported as 0.0 by the histogram. One `Latencies` with storage reserved before the window (fixing BUG-170), and with
its resolution in the record.

## CON-215 - Whether `sftp-server` can be run

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

Eight scripts carry the same `preflight` that starts it with `-h` and only looks at `start_error`; `sftp/open.rs::sftp_server` uses `executable()` and has its own search path. The
instrument's answer is the one that counts. If the early refusal is worth keeping, it belongs in `benches/lib/sftp.lua`, as the rest of what they
share does, together with the `--clock tokio` and `--sftp_server` rules that six scripts repeat.
