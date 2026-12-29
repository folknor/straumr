# Design reading: `crypto-public-key`

Scope: `bignum/`, `ec/`, `rsa/`, `mldsa/`, `mlkem/` and their `wycheproof/` suites in
`crates/straumr-crypto/src`. I followed questions into `keys/`, `ct/`, `hash/`, `zeroize.rs`,
`jose.rs` and `crates/straumr-tls/src/{signature_registry,tls/crypto,tls/pki,x509}`.

This comes from reading alone. Nothing was built, run or measured. Statements about speed are
operation counts or structure, not timings. I read all production code in the scope except the
three generated tables. Of the separate test files I read the Wycheproof suites, `ec/memcheck.rs`
and the RSA fixtures. For the others I have only the list of their functions.

Paths are relative to `crates/straumr-crypto/src` unless they begin with `crates/` or `tls:`.
`tls:` stands for `crates/straumr-tls/src`.

I found no wrong accept.

## What I would do first

1. **Turn the dependency between the algorithms and `keys` one way** (S1). `ec`, `rsa` and `mldsa`
   import `keys`, and `keys` imports them. This is behind several duplicated decisions (D1, D2) and
   behind error enums that carry variants no arithmetic can produce.
2. **Put one Weierstrass implementation over a field abstraction** (S2), and give plain residues,
   Montgomery residues and scalars different types in the same change (T1). This is a rewrite of
   `ec/` minus Curve25519. It is worth doing: P-256 has every good algorithm and P-384/P-521 have
   almost none, though most of the needed code exists.
3. **Split public from secret integers in the RSA API** (T2).
4. **Decide once that a private key is a handle** (D3). Today EC boxes its scalar, X25519, ML-KEM
   and the RSA blinding seed do not, and TLS makes up for two of the three.
5. **Use the asm mask barrier in the runtime Montgomery kernels** (D4). RSA private operations and
   P-256 scalar products use the weaker one, only because a kernel is shared with `const` code. The
   split that solves it is already written in `ec/p256_field.rs`.

---

## 1. Axes that should be types

### T1. `Uint<L>` is a plain residue, a Montgomery residue, a scalar and a modulus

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

### T2. `BoxedUint` is both the public modulus and the private exponent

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

### T3. The secret inputs of the raw `BoxedMontModulus` operations are untyped

`Montgomery` values carry an `Arc<()>` identity, and a value from another modulus panics. The plain
operands do not. `mul_mod`, `sub_residues` and `mul_plain` take any `&BoxedUint` with "for `a, b < n`"
in the documentation. In `rsa/private_op/crt.rs` residues modulo `p`, `q`, `rᵢ` and `n` go through
the same functions with the same type, and passing `m_q` to `mont_p.sub_residues` without the
`mont_p.reduce` compiles. The result check would catch it, at the price of the slow path on each
signature.

`limbs_at(n)` also **truncates** a wider value silently. The reduction is by convention.

Proposal: a `Residue` that holds the same identity as `Montgomery` and is made only by `reduce`.

### T4. Lazy and reduced limbs of Curve25519 have one type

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

### T5. Masks are bare `u64`, and `select` has two polarities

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

### T6. Table entries are arrays with a layout in a comment

`P256_GEN_TABLE` entries are `[u64; 8]` read as `x‖y`, and are picked apart limb by limb in
`scalar_mul`, `mul_generator`, `jac_add_naf_digit` and `gather_affine`. `ED25519_BASE_TABLE` entries
are `[u64; 15]`, split separately in `Niels::from_entry` and in `ifma.rs::niels_cached`. The P-384
table is typed (`ROWS: [[Affine; 32]; ..]` in `ec/weierstrass/p384.rs`), so a static table of structs
is known to work here. Do the same for the other two.

### T7. A `bool` that means failure

`mldsa/sample.rs::challenge` and `from_bytes` return `true` when sampling **failed**. Callers read
`if sample::challenge(..) { return Err(..) }`. A `bool` from a function of that name reads as success.
Return `Result<(), Exhausted>`.

### T8. Sizes in bits and salt lengths change integer type on the way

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

### T9. An ML-DSA signature has a type, and verification does not take it

`mldsa::Signature` binds a parameter set to checked framing. `PublicKey::verify` takes `&[u8]`, so:

- `Signature::parse` has no caller outside tests.
- The hints are parsed and thrown away by `parse`, and parsed again by `verify_mu`.
- Checking a signature of one set under a key of another is found out only through the length.

ECDSA has the right shape: `EcdsaSignature::from_der(der, curve)` and then `verify(msg, &sig)`. Give
`mldsa::Signature` its unpacked parts (commitment, `z`, hints), let `verify` take it, and keep
`verify_bytes` for convenience if it is wanted. RSA has no signature type at all, only `&[u8]` and
`Vec<u8>`.

### T10. The three shared secrets are three types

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

### T11. Outcomes that a caller cannot branch on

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
  needs the difference and so repeats the framing (D6).

---

## 2. Decisions made in more than one place

### D1. Does the public key in a private-key container belong to it, and what is it called if not?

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

### D2. Under which name is a DER fault inside a key filed?

- `keys/public.rs`: for EC and ML-DSA, `Error::Der(cause)` becomes `PublicKeyError::Der`. For RSA it
  stays `PublicKeyError::Rsa(Error::Der(..))`, and a test pins that.
- `keys/private.rs`: it stays inside the family for all four (`Ec(Der)`, `Rsa(Der)`, ...).
- `tls:tls/pki/rule.rs`: `of_rsa`, `of_ec` and `of_mldsa` flatten it again to `C::Der`.

The mapping `UnsupportedCurve -> UnsupportedAlgorithm` is also written twice, in
`keys/private.rs::ec_error` and in a closure in `keys/public.rs`.

They disagree today. Owner: one conversion per family beside `keys::Codec`, used by both directions.
With S1 done the algorithm modules would not see DER for envelopes at all, and most of this goes away.

### D3. Does moving a private key leave a copy of it behind?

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

### D4. Which barrier protects a mask made from a secret?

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

### D5. Is `x(R) ≡ r (mod n)`?

- `ec/ecdsa.rs`, `CurveArith for P256`: converts to affine with a full inversion, then `reduce_once`
  and compares.
- `ec/weierstrass.rs::affine_x_eq_mod_n`: compares `c·Z = X` for `c = r` and `c = r + n`, without an
  inversion.
- `ec/ecdsa.rs::sign`: `reduce_once` on the affine x.

This is the accept or reject of every ECDSA verification, answered by two different methods. I found no input where they differ. They rest on the same unstated premise, `p < 2n`, which holds
for curves of cofactor one and is only in comments.

It also shows a missed gain: P-256, the common case, pays for an inversion that P-384 avoids.
`straus_vartime` even has the Jacobian result, for which the test is `c·Z² = X`.

Owner: one generic function over the field of S2.

### D6. Is this SEC 1 point uncompressed?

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

### D7. How many primes may an RSA key have?

- `rsa/codec.rs::from_pkcs1_der_with_policy` checks twice: `policy.max_primes < 2` before anything is
  read, and `other_primes.len() + 2 >= policy.max_primes` in the loop.
- `rsa/key.rs::from_crt_components` checks `2 + others.len() > max_primes`.
- `RsaPrivateKey::assemble`, which says "every private key is made here", does **not** check it.

They agree. A third importer that goes straight to `assemble` would skip the limit silently. The
early checks bound work and should stay, but as calls to one `RsaPolicy::check_prime_count(observed)`,
with `assemble` as the chokepoint. For that `CheckedPublicParts` has to keep the policy it was
checked under, or become a `CheckedParts` that includes the factors.

### D8. Do supplied CRT values have to be right?

- `from_pkcs1_der_with_policy` reads `dP`, `dQ`, `qInv`, `dᵢ` and `tᵢ`, bounds their length and
  ignores them.
- `from_crt_components` refuses the key if one of them is wrong.

So the same key material is a good key in a PEM file and `InvalidKey` as components. Neither is
unsafe, since the values are always recomputed. It is still one question with two answers, and a file
with a corrupted `qInv` loads without a word. Pick one. I would check in both, since a wrong value
means that the file is damaged and the comparison costs nothing beside the inversion that is done
anyway. If compatibility argues against it, report it as an observation of the reader.

`from_crt_components` and its four public structs have no caller in this workspace outside tests.

### D9. Is this public exponent within the size limit?

`check_public_sizes` refuses more than `max_exponent_bits` with `Error::ExponentBits`.
`public_exponent_shape` then asks the same with `(2..=policy.max_exponent_bits)` and would answer
`Error::Exponent`. In production both run in this order inside `validate_public_params`, so the upper
end of the second is dead. It is alive for the test fixture `keygen_exponent_ok`, which is the only
reason the function takes a policy. Drop the upper bound from the shape.

### D10. Did the private operation give the right result?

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

### D11. What is the PSS profile of TLS and X.509?

"MGF1 over the same digest, a salt as long as the digest" is `rsa::DigestPss<D>::SPEC`. It is used by
`jose.rs`, `tls:x509/signer.rs` and, through `parameters()`, by `keys::PssParams::for_hash`. It is
built again by hand in:

- `tls:tls/crypto/sign.rs::sign_rsa`: `PssSpec::<Mgf1Scheme<D>>::new(PssSalt::Digest)`,
- `tls:signature_registry/mod.rs::rsa_fits`: `PssSalt::Digest` for handshakes, with the scheme chosen
  separately.

They agree. Use `DigestPss::<D>::SPEC` in both. `rsa_fits` could then ask `SPEC.fits(key)` for a
handshake.

### D12. What does verification say when the modulus has no room for the encoding?

- PKCS#1 v1.5: `verify_pkcs1v15` performs the public operation, and then `pkcs1_encode` returns
  `Error::Pkcs1Capacity`.
- PSS: `PssSpec::check` returns `Error::Verification`.

These disagree today. `tls:tls/pki/rule.rs` carries the difference to diagnostics (`EncodingCapacity`
against `Verification`). The documentation mentions `Pkcs1Capacity` for signing only. A verifier should
answer `Verification` in both cases, or both should say that the key is too small and do so before the
exponentiation.

Likewise a curve mismatch is `Verification` in `EcPublicKey::verify_prehash` and `CurveMismatch` in
`diffie_hellman`.

### D13. What is it called when a bounded search runs out?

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

### D14. How is ML-KEM key generation randomness drawn?

`KeySeeds::reserve` fills both seeds with one request, for TLS. `KeySeeds::try_generate` makes two.
Both are correct, and their documentation says that they differ. The result is that the number of draws
of "generate an ML-KEM key" depends on the entry point. Keep one.

### Looked at and not a finding

- Checking RSA sizes on the DER and again on the integers: one answer, confirmed.
- The 2048-bit floors of `jose.rs`, of `tls:x509/sct.rs` and of the signature policy: three rules from
  three standards, and the comments say so.
- The scheme table in `tls:signature_registry/scheme.rs`: one owner, checked at compile time.
- `emsa::PssLayout`: one layout for signing, verification and `fits`. A model for the rest.
- `keys::Codec` for algorithm parameters: one owner for both directions.
- `value_on_a_curve!` and `on_curve!` in `ec/curves.rs`: dispatch in one place, and a new curve cannot
  fall through.
- The two dispatchers to IFMA for X25519 share `curve25519::backend()`.
- Newton inversion modulo a power of two (`inv_mod_2_64`, `inverse_mod_2_62`), window extraction and
  digit packing exist several times. That is code and not a decision.

---

## 3. Structure

### S1. `keys` and the algorithm modules depend on each other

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

What it buys: D1 and D2 disappear, the per-type `from_pkcs8_*` families with and without policy and
password go, and `ec::Error` and `rsa::Error` lose their container variants. A new algorithm gets every
container by implementing one trait.

### S2. `ec` holds two implementations of prime curves, split by history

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

### S3. `ec/key.rs` does four jobs

It has the key types, the ECDSA and ECDH operations, the DER of signatures, and SEC 1 with PKCS#8 and
PEM. RSA (`key.rs`, `codec.rs`) and ML-DSA (`mod.rs`, `encoding.rs`) separate these. `ec/x25519.rs`
mixes the function, the keys, the errors and PKCS#8 as well. After S1 each should be: the key, its
operations, its own format.

### S4. The uniform sampler lives in the prime search

`bignum/prime.rs` owns `draw`, `uniform_below`, `DRAW_LIMIT` and `DrawError`. The users are Miller-Rabin
and EC key generation (`ec/values.rs`). `rsa/work.rs` begins by explaining that these limits are
elsewhere. Rejection sampling is randomness and not primality: move it to `rng/sample.rs`, where
`RngError::RetryLimitExceeded` already is (see D13).

`rsa/work.rs` collects constants of two unrelated subjects, the prime search and the blinding cache.
Each belongs beside the code that it limits.

### S5. `bignum` is a public module for one type

`bignum` is public so that RSA users can name `BoxedUint` and `WidthError`. With T2 the two integer
types belong to `rsa` as its vocabulary, and `bignum` becomes private. Its opening comment, which tells
users that most of the module is not for them, goes with it.

Inside, `Uint` and `BoxedUint` are two integer types with separately written `reduce`, `shr_bits`,
`bit_len`, comparisons and byte codecs. Limb slices could carry both. That is code and not a
decision, so it is a low priority.

### S6. ML-DSA does not use the batched Keccak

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

### S7. ML-KEM and ML-DSA have no common shape

ML-KEM uses const generics, stack arrays and one type per set. ML-DSA uses a run-time enum, `Vec`s and
one type for all sets. Either can be defended, and I would not unify the arithmetic. The vocabulary is
another matter: both export `ParameterSet`, `KeyForm` and `ImportFault`, with different meanings. The
names of the types follow four styles (`EcPublicKey`, `RsaPublicKey`, `X25519PublicKey`,
`mldsa::PublicKey`, `MlKem768EncapsKey`). In a crate whose modules are all public, pick one.

`mlkem::ParameterSet` has no `ALL`, no lengths and no use beyond the text of an error.

### S8. Tests that mirror an earlier design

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

---

## 4. Other observations

- **`ladder_kernel` in `bignum/ifma.rs` wipes `n` and `rr` and not `k0`.** `k0` is `−p⁻¹ mod 2^52` and
  gives the low 52 bits of an RSA prime. In `IfmaModulus` it is in a `Zeroizing`. The copy
  `[u64; K]` on the stack is not wiped. The comment on `Zv` says that not every temporary is, but this
  is a named local beside two that are. The effect is small.
- **Miller-Rabin leaves the Montgomery domain and enters it again** in each round
  (`bignum/prime.rs`: `pow`, then `to_mont`). A power that returns `Montgomery` saves two
  multiplications for each round, and the comparison with 1 and `n − 1` could be done in the domain. The
  gain is tiny beside the exponentiation.
- **P-521 key generation and signing** use the general ladder for the base point (S2). No TLS group
  uses P-521, so this matters for certificate signing alone.
- **`EcdsaSignature::halves`** returns public numbers as `SecretBytes`. It is harmless, and blurs what
  that type says.
- **`HashId` has no const equality**, so `tls:signature_registry/scheme.rs` compares
  `curve.natural_hash() as u8 != hash as u8`. A `const fn same(self, other)` on `HashId` says it
  better.
- **Whether two public keys are the same** is answered in `tls:x509/cert/parse.rs::certifies` and in
  tests by comparing DER encodings, because `RsaPublicKey`, `EcPublicKey` and `AnyPublicKey` have no
  `PartialEq`, while `X25519PublicKey`, `mldsa::PublicKey` and the ML-KEM keys do. Equality of values
  belongs on the types. The question whether a PSS restriction counts should stay where it is.
- **Misplaced documentation.** In `ec/p256_field.rs` the description of `mask_from_bit` is attached to
  a `use`. In `rsa/key.rs` the documentation of `validate_private_components` has a stray `///` in
  the middle of a line.
- **Attribution of work.** `BoxedMontModulus::new` builds the IFMA form of every modulus on capable
  CPUs, including one for each Miller-Rabin candidate. Those do use it, for the ladder but not for the
  squarings after it, which are portable.

## 5. Order of work

1. Independent and small: D5 for P-256 and safegcd for the wide curves (S2), D4, D9, D10, D11, D12, the
   documentation in D13, S4, S8.
2. S6.
3. S1, together with D1, D2, D6 and the error split of T11.
4. T2 with S5, D7 and D8, since all of them change the RSA constructors.
5. D3 as one change across all key types, and then the removal of the boxes in TLS.
6. S2 with T1, T5 and T6. The differential tests against the generic engine have to stay in place
   throughout, and the exceptional-case argument for the Jacobian ladder has to be made for each new
   order before it is used there.
