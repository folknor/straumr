# Hygiene hunt: tls-pubkey

Scope: `bignum/`, `ec/`, `rsa/`, `mldsa/`, `mlkem/`, `signature_registry/`,
`wycheproof/` under `crates/straumr-tls/src`, and the vectors and converters in
`testdata/` and `tools/`. Everything below comes from reading; nothing was built,
run or measured. Paths are relative to `crates/straumr-tls/` unless they start
with `crates/`, `docs/` or `scripts/`. "Production" means not under `cfg(test)`.

The three big generated tables were not read. The long test files
(`rsa/tests/boxed.rs`, `rsa/tests/encoding.rs`, the tests at the end of
`boxed_montgomery.rs` and `curve25519/field.rs`, `curve25519/ifma.rs`) were
searched or partly read, not read in full.

In short, five things stand out:

- A CRT fault during RSA signing is repaired in silence (3.1).
- The same kind of failure gets a different answer from each algorithm: a
  malformed signature (4.1), an unknown curve (4.2), an entropy failure (4.3).
- The facts about a signature algorithm live in about ten hand-kept matches (1.1).
- A lot of code from the larger crate this was cut from is still compiled and
  public but has no production caller, chiefly fixed-width modular
  exponentiation and the generic RSA traits (10.1, 10.2).
- Wiping and PKCS#8 assembly are done by hand per type, although a type or a
  helper that does it already exists (5.1, 5.2).

---

## 1. One value, one owner

### 1.1 What a signature algorithm is, is spread over about ten matches

`signature_registry/mod.rs` opens by saying that a single static table replaced
the hand-rolled switches. The `registry!` table holds the entry and its name.
Everything else is a separate match that has to be edited with it:

| Fact | Where |
|---|---|
| scheme to algorithm | `find_by_tls_scheme` |
| schemes and offer order | `SCHEMES` (15 entries, literal length) |
| RSA signing preference | `RSA_SCHEMES`, `tls/crypto/sign.rs` |
| PSS scheme to digest | `rsa_pss_digest`, `tls/crypto/sign.rs` |
| digest to the pair of PSS schemes | `tls12_names` |
| digest and key form to PSS entry | `AnyPublicKey::signature_algorithm`, `x509/pubkey.rs` |
| any-curve entry to its pairs | `operations` |
| pair to curve | `curve` |
| which key makes it | `operation` |
| digest and encoding size | `rsa_fits` |
| ML-DSA set to scheme | `SigningKey::schemes`, `tls/crypto/sign.rs` |
| ML-DSA set to entry | the `entries!` macro in `signature_registry/mldsa.rs` |
| issuance identifier | `SignatureAlgId`, `x509/signer.rs` |

Several end in a wildcard, so the compiler does not ask about a new entry:
`rsa_fits` answers `false`, `curve` answers `None`, and `operation` treats
anything unknown as ECDSA. A forgotten arm therefore gives an algorithm that is
registered and permitted but silently never usable.

The copies agree today, and `a_tls_scheme_has_one_meaning_for_a_version_and_use`
pins the scheme mapping, including that whatever verifies is in `SCHEMES`.

Better shape: one row per algorithm in `registry!`, with family, digest, curve or
parameter set, key form, TLS 1.3 scheme, TLS 1.2 scheme and OID. The matches
become lookups in it. `SignatureAlgId` could be `AlgorithmId` plus PSS parameters.

Enforceable: yes, by type. With the fields in the row, a missing fact does not
compile. As a first step, remove the `_` arms on `AlgorithmId`;
`clippy::wildcard_enum_match_arm` on this module would hold that.

### 1.2 `rsa_fits` restates the size rules of the encoder

`rsa_fits` has `+ 11` for PKCS#1, `hash + 2` for PSS, and 32, 48 and 64 for the
digests and both SHAKEs. `rsa/emsa.rs` has the same rules in `encode_pkcs1v15`
(`t_len + 11`) and `emsa_pss_encode` (`h_len + s_len + 2`), with the lengths in
`PssHasher::H_LEN` and `PssShake::OUTPUT_LEN`. If they part, a key is offered for
a signature it cannot make, or refused for one it can.

`rsa_contract_signature_capacity` checks the policy against literal minimums, not
against the encoder. Put `fits(mod_bits)` on `PssSpec` and beside
`encode_pkcs1v15`, use it in the encoder, and have `rsa_fits` call it. Enforceable
by having only one function, or by a test that signs at the minimum size and one
bit below.

### 1.3 Matching a `HashId` to its digest type is written out per operation

The three-armed `match hash { Sha256 => f::<Sha256>(), ... }` that turns a runtime
hash into a type is in `BoxedEcdsaPrivateKey::sign_natural` (`ec/boxed.rs`),
`verify_with_params` (`signature_registry/rsa.rs`), `sign_rsa_pss`
(`tls/crypto/sign.rs`) and `CertSigner::sign` (`x509/signer.rs`). `sign_rsa_tls12`
does it on the scheme. `ec/curves.rs` already solves the same problem for curves
with `with_curve!`. A `with_digest!` beside `HashId` would leave one. A text rule
on `HashId::Sha256 =>` outside its owner could hold it, with exceptions for the
matches that yield data.

### 1.4 "Give up after 128 draws" has no name and two owners

`random_scalar` (`ec/boxed.rs`) and `random_base` (`bignum/prime.rs`) both loop
`0..128`, mask the top byte to the bit length (written differently), test the
range and return `RetryLimitExceeded`. The number is repeated in three doc
comments and three test assertions. The RSA key generator next door names all its
bounds (`ROUNDS`, `WINDOW`, `WINDOWS`, `PAIRS`).

One `uniform_below(low, n, rng)` in `bignum` would own the sampling and the limit.
Enforceable by having only one sampler; no lint finds a second one reliably.

### 1.5 PEM labels are literals at every use

`"PRIVATE KEY"` is spelled in `rsa/codec.rs` (three times), `ec/boxed.rs` (twice),
`ec/x25519.rs` (twice) and `x509/privkey.rs`. `"RSA PRIVATE KEY"` is in
`rsa/codec.rs` three times, `"EC PRIVATE KEY"` in `ec/boxed.rs` twice.
`"ENCRYPTED PRIVATE KEY"` is a constant in `der/pkcs8/pbes2.rs` and a literal in
`x509/privkey.rs`. Some labels are constants already (`PUBLIC_LABEL` in
`rsa/codec.rs`, `SPKI_LABEL` in `x509/pubkey.rs`).

The rule for recognising a document has already diverged:

- `Ps256Signer::from_pem` (`rsa/jose.rs`) decides with
  `trim_start().starts_with("-----BEGIN RSA PRIVATE KEY-----")`.
- `AnyPrivateKey::from_pkcs8_pem` uses `contains`.
- `pem_decode` uses `find`, so it allows text before the first boundary.

A PKCS#1 file with a comment above the key therefore loads through
`BoxedRsaPrivateKey::from_pkcs1_pem` and fails through `Ps256Signer::from_pem`,
which takes it for PKCS#8 and reports a bare PEM error.

An enum `PemLabel` taken by `pem_encode` and `pem_decode`, and one `pem_kind(text)`
in `der`, would fix both. Enforceable by the signature, or by a text rule on
`"[A-Z ]*PRIVATE KEY"` outside `der/pem.rs`.

### 1.6 The strength floor of the TLS policy doubles as the PS256 rule

`rsa/jose.rs` takes `DEFAULT_MIN_RSA_BITS` from `signature_registry` as the
minimum for PS256 and cites RFC 7518, which demands 2048. `rsa/keygen.rs` takes
the same constant as the smallest size it generates. These are three facts that
happen to be 2048: the default policy of a TLS verifier, a requirement of a
standard, and what key generation offers. Raising the TLS default to 3072 would
make `Ps256Signer` refuse keys that the RFC allows, under a comment that says the
RFC demands it.

It also points the wrong way: `rsa/` is a primitive and depends on the policy
layer above it, which depends on `rsa/`. Give PS256 its own constant. Let
`RsaPolicy` hold the sizes and have the policy read them. A rule that `rsa/`, `ec/`,
`bignum/`, `mldsa/` and `mlkem/` do not name `crate::signature_registry` or
`crate::tls` is a one-line textlint.

### 1.7 The largest RSA modulus has four answers

- `RsaPolicy::max_bits` is 16384, for parsing and for `Ps256Signer`.
- `SignaturePolicy::MAX_RSA_BITS` is 8192, for peers and key generation.
- The IFMA kernels stop at 6654 bits (`MAX_V` in `bignum/ifma.rs`).
- Paired CRT halves stop at RSA-6144 (`MAX_PAIR_V`).

The first two are explained where they stand. The last two mean that a permitted
RSA-8192 key falls back to the portable ladder on a CPU that has IFMA:
`IfmaModulus::new` returns `None` and nothing says so. The sources state it, and
`CPU.md` does not. A `const` assertion relating `MAX_V` to `MAX_RSA_BITS`, or a
sentence in `CPU.md`, would make the choice visible.

### 1.8 SHAKE rates and the domain byte are typed into the lattice code

168 is `XOF_BLOCK` in `mlkem/indcpa.rs`, a literal in `mldsa/sample.rs`, and an
argument in `hash/shake.rs`. 136 is a literal in `getnoise_xn`
(`mlkem/indcpa.rs`), in `mldsa/sample.rs`, and implied by the 272 of
`mldsa/sample.rs::challenge`. The SHAKE domain byte is passed by hand to
`KeccakXn::new`, as `0x1F` in one ML-KEM call and `0x1f` in the other. A wrong rate
there would give a different, self-consistent hash; only the known answers would
catch it.

`Shake128::RATE` and `Shake256::RATE`, and `KeccakXn::shake128(kernel, msgs)` /
`shake256`, would make the bad call impossible to write.

### 1.9 The size of an ML-KEM polynomial is a constant and a literal

`POLYBYTES = 384` lives in `mlkem/indcpa.rs`, while `encode`, `is_canonical` and
`from_bytes` in `mlkem/poly.rs` take `[u8; 384]`. The array types keep them in
step at compile time, so this is only naming. ML-DSA has no names at all for its
packed sizes: 320 (t1), 416 (t0), 96 and 128 (noise), 192 and 128 (w1) are spread
over `mldsa/mod.rs` and `mldsa/sign.rs`, and 640 in `mldsa/sample.rs` is the largest
`z_bytes()`.

### 1.10 `mlkem` exports the ML-KEM-768 sizes twice

`ENCAPS_KEY_BYTES`, `DECAPS_KEY_BYTES` and `CIPHERTEXT_BYTES` are public free
constants of the module and equal the `BYTES` of the 768 types. Their names do not
say 768, and the module covers 1024 too. Outside the module only a test
(`tls/conn/tests/retry.rs`) uses one. Production uses `BYTES`. Remove them;
nothing needs enforcing afterwards.

### 1.11 "The one OID table" is not the only one

`ec/boxed.rs`, `ec/x25519.rs` and `ec/curves.rs` refer to "the one OID table in
`crate::x509::oid`". Outside it are the ML-DSA OIDs, owned by
`mldsa/encoding.rs` and re-exported by the table; `PRIME_FIELD_OID` in
`ec/parameters.rs`; and the PBES2 set in `der/pkcs8/pbes2.rs`.
`EC_PUBLIC_KEY_OID` and `X25519_OID` are local second names for table entries.

Either move the arcs into the table or drop the claim. A text rule on
`&\[(1|2), \d+, \d+` in non-test code outside the table would hold it.

### 1.12 Field constants of P-256 exist twice

`ec/p256.rs` reads `b`, `gx`, `gy` and `n` from the table in `ec/curves.rs`. The
prime comes from `P_LIMBS` in `ec/p256_field.rs`, typed separately. That module
needs it in a special form, but nothing compares the two directly. The tests of
the field use `P` itself for the oracle, so a wrong prime would show only through
the curve-level tests. Add `const _: () = assert!(...)` comparing `P` with
`CurveId::P256.params().p`.

### 1.13 Limb helpers were copied instead of imported

- `mac`, `adc`, `sbb`: `bignum/mul.rs` and `bignum/uint.rs`, and again in
  `ec/weierstrass.rs` with identical bodies.
- `neg_inv_mod_2_64` in `ec/weierstrass.rs` is `inv_mod_2_64` of
  `bignum/montgomery.rs` plus a negation.
- `bit_len` in `ec/weierstrass.rs` exists because `Uint::bit_len` is not `const`.
  Making that one `const` removes the copy.
- CIOS multiplication: `mont_mul_kernel` in `bignum/montgomery.rs` and `mont_mul`
  in `ec/weierstrass.rs`. The second exists so that the modulus is an immediate.
- `add_mod` / `sub_mod`: `bignum/montgomery.rs`, `ec/weierstrass.rs`, and the
  slice forms in `bignum/boxed_montgomery.rs` and `bignum/inverse.rs`.

The last pair is a trap. `sub_mod_limbs(n, a, b)` in `boxed_montgomery.rs` and
`sub_mod_limbs(a, b, m)` in `inverse.rs` have the same body, name and types, and
the modulus at opposite ends. Keep one.

The masks differ for a stated reason: `bignum/montgomery.rs` uses `black_box`
because the assembly barrier cannot run in a `const fn`. So `ct::barrier` is not
quite the one barrier that the lint `ct-barrier-owner` describes. The rule looks
only for the assembly string and does not see `black_box` used as a barrier in
`bignum/montgomery.rs` and `bignum/ifma.rs`. Extend it, with those two named as
exceptions.

### 1.14 `mask_from_bit` has three wrappers

`ct::barrier::mask_from_bit` is re-exported by `ec/p256_field.rs`, wrapped by
`ec/p256.rs`, wrapped by `ec/curve25519/field.rs` and wrapped as `mask` in
`ec/weierstrass.rs`. The equality mask is written twice, `mask_eq` in `p256.rs`
and `eq_mask` in `field.rs`, with one barrier and two. If the second barrier is
needed for the reason given in `field.rs`, P-256's scan of its table has the same
reason. One `ct::barrier::eq_mask` settles it.

### 1.15 The range check of a scalar is written twice

`in_range` is in `ec/boxed.rs` for `BoxedUint` and in `ec/ecdsa.rs` for `Uint`,
since keys and signatures are heap integers and the arithmetic is on the stack
(see 10.8). `der_magnitude_len` in `ec/boxed.rs` is a second version of
`der::unsigned_magnitude`, which `ec/parameters.rs` next to it uses.

### 1.16 X25519 clamping is written twice

`x25519` and `x25519_base` in `ec/x25519.rs` each clamp with the same three
lines, and a test has a third copy. A `clamped()` on the key would do. Harmless
today; the two paths must agree, or public key and secret stop matching.
`base_comb_matches_ladder` would notice.

---

## 2. Values nobody can find, change or trust

### 2.1 Nothing says what the tunables of this scope are

They are, as far as I found:

| Tunable | Value | Where |
|---|---|---|
| `RsaPolicy` | 1024 or 256 to 16384 bits, `e` below 2^256, 8 primes | `rsa/mod.rs` |
| `MAX_RSA_BITS`, `DEFAULT_MIN_RSA_BITS` | 8192, 2048 | `signature_registry/mod.rs` |
| `REFRESH_INTERVAL`, `TABLE` | 64 operations, 16 | `rsa/private_op.rs` |
| `ROUNDS`, `WINDOW`, `WINDOWS`, `PAIRS` | 64, 2^15, 8, 512 | `rsa/keygen.rs` |
| `TRIAL_DIVISION_BOUND`, `MR_FIXED_SQUARINGS` | 2^14, 64 | `bignum/prime.rs` |
| `ATTEMPTS` | 821 | `mldsa/sign.rs` |
| draws per scalar or base | 128 | `ec/boxed.rs`, `bignum/prime.rs` |
| `COMB_W` | 5 | `ec/p256.rs` |
| `MAX_V`, `MAX_PAIR_V` | 16, 8 | `bignum/ifma.rs` |

Most are explained well where they stand, and most are nobody's to change. Two
matter to an operator and are hard to find: the ceiling on a peer's RSA key and
the parse floor. `docs/security.md` lists limits for HTTP/2 and none of these. A
short table there or in `CPU.md` would answer the question. The TLS engines have
`tls/limits.rs` with a lint; the sizes a peer can choose here have no equal.

### 2.2 `MAX_RSA_BITS` cannot be changed

`min_rsa_bits` is a field that callers can set. The maximum is a constant with no
way in. A caller with an RSA-16384 root cannot admit it, and one who wants to cap
verification cost at 4096 cannot either. The minimum can also be set above the
maximum. Then no RSA is left, which is documented and not refused where it is set.

### 2.3 Policy variants of the parsers are incomplete

The doc of `RsaPolicy` says it is passed to the `*_with_policy` form of each
parser. Missing forms:

- `BoxedRsaPublicKey::from_pkcs1_pem`
- `BoxedRsaPrivateKey::from_pkcs8_der_encrypted`
- `AnyPrivateKey::from_pkcs8_der` and `from_pkcs8_pem`, which fix
  `RsaPolicy::DEFAULT` for private keys, while `AnyPublicKey` takes a policy and
  `Pkcs8ReadOptions` already carries limits for the envelope

So an encrypted legacy key can be read by no public path, and the generic loader
cannot be told a stricter floor. One parser that always takes a policy, with
`Default`, would replace the pairs. Enforceable by the signature.

### 2.4 `BLINDING_REFRESH_INTERVAL` is public and informs nobody

`rsa/mod.rs` exports it. No crate, bench or doc names it. It reports a constant
that a caller can neither set nor act on. Make it private again.

---

## 3. One channel, one implementation

### 3.1 A CRT fault while signing leaves no trace

`raw_private_checked_boxed` (`rsa/private_op.rs`) computes the signature by CRT
and checks it with the public exponent. If the check fails it runs the full-width
path and returns that. The caller gets a correct signature, and nothing is
reported.

A key that passed import does not fail that check unless the machine
miscomputed, memory was damaged, a kernel is wrong, or somebody is injecting
faults. The comment in the code names the attack (Boneh, DeMillo, Lipton). It is
the most significant thing that can happen in this file, and the operator's only
hint is that signing got slower. The full-width power is several times the work,
and if the damage is in the key's CRT values it is paid on every signature from
then on.

The same function's failure to take a lock is reported as an event. So the trivial
case has a diagnostic and the serious one has none. `keygen.rs` knows it: "Signing
goes on without that path if its result is wrong, so a signature would not tell
that it does not work."

Add `Event::TlsRsaCrtFault` at `Level::Warn` or `Error`, and consider whether a key
that has done this once should go on using the CRT. Enforceable by a test:
`corrupted_crt_half_falls_back_to_correct_signature` already builds the case and
could require the event.

### 3.2 Entropy failure is two events, and RSA uses the general one

`straumr_diagnostics::Event` has `EntropyUnavailable` and `TlsEntropyUnavailable`.
The connection code of `straumr-tls` reports the second. `ambient_salt` in
`rsa/private_op.rs` reports the first, which straumr-http, -ws, -sftp, -proxy and
-server use too. Someone filtering for TLS misses it, and whoever sees it cannot
tell which component it was. In this case the operation did not fail either: it
went on with a zero salt. That deserves its own event, since the other uses mean
"refused". A textlint can require that `straumr-tls` names only `Tls*` events.

### 3.3 Both events are at `Debug` and carry nothing

`Level` puts them in the catch-all `_ => Level::Debug`. Signing with a zero salt
weakens the blinding to what the key and a counter give (the module docs say
forked copies then replay each other), so `Warn` fits better.

`TlsBlindingCacheBusy` is the opposite case. It is sent once per signature that
finds the lock taken, so a busy server with one RSA key emits it constantly for
something that is normal and handled. A count, or nothing, would serve better.

### 3.4 `Debug` of post-quantum keys fills the log

`MlKem*EncapsKey` prints its 1184 or 1568 bytes as a list of decimals, the
ciphertext types derive the same, and `mldsa::PublicKey` derives `Debug` and prints
1312 to 2592 bytes plus `tr`. `AnyPublicKey` carries the last one along. These are
public values, so nothing leaks. But one `{key:?}` becomes a line of many
kilobytes, while the RSA and EC types print a width. Print the set and a short
digest. A test over the public key types that bounds the length of `{:?}` would
hold it.

### 3.5 Two test-side notes on the channel

`wycheproof/common.rs` prints its tally with `println!`, and `mldsa/tests.rs`
prints the OpenSSL version with `eprintln!`, beside `cpu::report_kernel`, the owner
for kernel lines. This is test output and only matters if the logs are read by a
tool.

---

## 4. Errors

### 4.1 A malformed signature is `Decode` for ECDSA and `DecryptError` for the rest

`verify_signature` in `tls/crypto/sign.rs` documents: "`Error::Decode`: the
signature is malformed." It matches `X509Error::Malformed` and
`X509Error::Ec(Malformed)`. What the entries hand it:

| Algorithm | Malformed signature arrives as | TLS says |
|---|---|---|
| ECDSA | `Error::Ec(ec::Error::Malformed)` | `Decode` |
| ML-DSA | `Error::Verification` | `DecryptError` |
| RSA, wrong length | `Error::Rsa(rsa::Error::InvalidLength)` | `DecryptError` |

For ML-DSA the cause is destroyed in `signature_registry/mldsa.rs`:
`.map_err(|_| Error::Verification)`. The primitive had said
`MalformedSignature`. The RSA and EC entries wrap theirs, so `source()` leads to
the reason there and not here. Rule 7 of `reference/error-model.md` says that a
cause survives until the caller has it. `x509::Error` needs an `MlDsa` variant,
and the mapping needs all three.

`verifiers_refuse_by_cause` covers only ECDSA. Extending it to one malformed
signature per family would hold the rule.

### 4.2 An unsupported curve is "unsupported" in a certificate and "malformed" in a key

`AnyPublicKey::from_spki_der` answers an EC key on an unknown curve with
`UnsupportedAlgorithm`. `CurveId::from_ec_parameters_der` answers the same OID
with `ec::Error::Malformed`, and all private key parsers go through it. So loading
a well-formed secp256k1 or Brainpool key file says "malformed elliptic-curve
encoding", and the operator looks for damage in a file that is fine. If the same
curve is written with explicit parameters, the answer is a third one,
`InvalidInput`.

Add `ec::Error::UnsupportedCurve`, return it from all three, and map it to
`UnsupportedAlgorithm` in `x509`. A table test over the curves in
`testdata/ec-explicit` and their OIDs, for both parsers, would hold it.

`BoxedEcdsaPrivateKey::from_pkcs8_der` has the same fault for a key of another
type: an RSA key gives `Malformed`.

### 4.3 `ec::Error` cannot say why

`rsa::Error` has `Der(cause)` and `Entropy(cause)`. `ec::Error` has neither:

- `ec/boxed.rs` and `ec/parameters.rs` drop the DER or PEM error at every step
  with `map_err(|_| Error::Malformed)`, over thirty times. A wrong PEM label,
  trailing data and a bad tag look alike.
- `ecdsa::sign` turns a failure of the nonce generator (an `RngError`) into
  `InvalidInput`, "invalid elliptic-curve input". There was nothing wrong with the
  input.
- `InvalidInput` also covers an off-curve point, a scalar out of range, peers on
  different curves, a public key that is not the private key's, and an unsupported
  explicit curve.

`tls/crypto/sign.rs` then turns whatever ECDSA signing said into
`HandshakeFailure`, where RSA keeps `Entropy` and `OwnSignatureInvalid` apart.

ML-DSA's DER functions return `der::Error` and turn `mldsa::Error::InvalidKey`,
such as a public key that does not match, into `Malformed`.

Give `ec::Error` and the ML-DSA importers `Der(der::Error)` and `Entropy(RngError)`
as RSA has. With `From<der::Error>`, `?` replaces the closures. A textlint on
`map_err\(\|_\|` in these modules, with a marker for the deliberate ones, keeps it.

### 4.4 Oversized and out-of-range signature numbers are told apart by accident

`BoxedEcdsaSignature::from_der` returns `Malformed` if `r` or `s` has more bytes
than the order, and `Verification` if it is above the order but not longer. Both
are well-formed DER for a number out of range. Through 4.1 the peer gets two
different alerts for one fault. The test
`der_signature_components_must_be_nonzero_and_below_the_order` pins this. The
bound on the allocation is right; only the error should be the same.

### 4.5 Key export panics on a key without primes, also where it returns a `Result`

`BoxedRsaPrivateKey::to_pkcs1_der` asserts that the primes are there. Everything
above inherits it: `to_pkcs1_pem`, `to_pkcs8_der`, `to_pkcs8_pem`. The encrypted
forms, `to_pkcs8_der_encrypted` and `to_pkcs8_pem_encrypted`, already return
`Result`, and panic all the same; their docs do not say so. `from_components`,
which makes such keys, is public, so a caller who builds a key from a JWK or HSM
export without primes aborts the process by saving it.

It should be an error. Better, make it unwritable: the two kinds of key are
already different in blinding, CRT and export, so a key with primes could be its
own type, or `primes: Option<Factors>` inside, in place of `p` and `q` that are
zero to mean absent, `phi_n_minus_1: Option`, and `crt: Option`.

### 4.6 The unchecked constructors panic on an even modulus

`from_components`, `from_components_with_primes` and
`from_components_with_other_primes` panic for an even or zero `n`, which is
documented, and check nothing else. The checked constructor from components,
`from_crt_components`, exists only in `rsa/fixtures.rs` for tests. So a caller with
raw numbers has the choice of a panic or writing DER to reach a check.
`Ps256Signer::new` documents that it relies on signing to find a bad key. Promote
the checked one to the public API and make the unchecked ones crate-private.

### 4.7 A PSS salt that can only be verified is refused at run time

`PssSpec::sign` returns `InvalidSaltPolicy` for `PssSalt::Any`. The error variant
exists for this alone. Verification takes `Option<usize>` anyway, so `sign` could
take a type without `Any`, and the variant goes away.

### 4.8 `EncapsKeyCheckError` names one of three faults

It is a unit struct returned for a bad coefficient in an encapsulation key, for one
inside a decapsulation key, and for a wrong hash in a decapsulation key. Its name
is about encapsulation keys, and `from_bytes_validated` of a decapsulation key
returns it. It is also a public type without `#[non_exhaustive]` that anybody can
construct (rule 9). The TLS code drops it, so only direct callers notice.

### 4.9 Four shapes for "it did not verify"

`rsa`, `ec` and `mldsa` have an `Error` enum each, `ec::x25519` has
`X25519Error`, a one-variant enum outside `ec::Error`, and `mlkem` a unit struct.
Display texts of `ec::Error` say "ECDSA" for a type that ECDH returns as well. No
harm, but 4.1 to 4.3 come from each module deciding alone.

---

## 5. Policy invented per call site

### 5.1 Wiping is done by the type and again by hand

`BoxedUint` implements `Drop` and wipes itself. On top of that:

- `rsa/private_op.rs` calls `.zeroize()` on `BoxedUint` locals about forty times,
  including `core::mem::swap` dances whose only purpose is to wipe the old value.
- `BoxedRsaCrt`, `BoxedRsaOtherPrime`, `BoxedRsaPrivateKey`,
  `BoxedEcdsaPrivateKey` and `BoxedEcdhPrivateKey` have `Drop` impls that wipe
  fields which wipe themselves. For the two EC keys and the two CRT structs that is
  all the impl does.

The cost is not the second write. It is that the code reads as if forgetting a line
were a leak, so each new local gets one, and the arithmetic is hard to see.
`invertible_blinder`, `raw_private_full_width` and `derive_crt_boxed` in the same
file rely on the drop and are correct.

Where the type does not wipe, the hand-written calls do matter, and there the style
varies too: `mlkem/indcpa.rs::pke_keygen` wipes `g_in`, `g` and `sigma32` at the
end of the function, and an unwinding panic before that skips it. The rest of the
file uses `Zeroizing`. `boxed_montgomery.rs` calls `zeroize_limbs` at the end of
each function on plain `Vec<Limb>`, over twenty times, where `Zeroizing` or a
scratch type would do it once. `BoxedMontModulus` itself holds `Vec<Limb>`.

Rule to adopt: a secret is held in a type that wipes on drop. Then `.zeroize()` is
needed only inside such types. Enforceable by a textlint on `\.zeroize\(\)` in
`rsa/`, and by making `BoxedUint::zeroize` private to `bignum`.

### 5.2 Five ways to build a PKCS#8 key, and two promises about wiping it

The envelope (version, algorithm, OCTET STRING) is assembled in
`rsa/codec.rs::to_pkcs8_der`, `ec/boxed.rs::to_pkcs8_der`,
`der::pkcs8::encode_curve_private_key` (X25519) and
`mldsa/encoding.rs::to_pkcs8_der`; the SEC1 form in `ec/boxed.rs` is a fifth of the
same shape. RSA and ML-DSA use `Zeroizing::der_tlv` and `der_concat`. EC and X25519
size a `Vec` by hand and `extend_from_slice`. All four need the same care, and the
helpers that give it exist in `der/writer.rs`.

The results differ as well: ML-DSA returns `Zeroizing<Vec<u8>>`, and RSA, EC and
X25519 return a plain `Vec<u8>` with the private key in it. Every in-crate caller
wraps it again; outside callers have to know. All `*_pem` forms return a plain
`String`.

One `der::pkcs8::encode(alg, params, key) -> Zeroizing<Vec<u8>>` for all four.
Enforceable by return type: private key material leaves only in `Zeroizing`.

### 5.3 Raw secret bytes leave the types in three ways

- `BoxedEcdsaPrivateKey::to_bytes` returns `Zeroizing<Vec<u8>>`.
- `X25519PrivateKey::to_bytes` returns `[u8; 32]` and tells the caller to wipe it.
- `MlKem*DecapsKey::to_bytes` returns `[u8; 2400]` or `[u8; 3168]`, likewise.

Imports have the same split: `X25519PrivateKey::from_bytes` and
`MlKem*DecapsKey::from_bytes_validated` take the array by value, so a copy stays
with the caller, while `from_seeds` and ML-DSA borrow. Return `Zeroizing` and
borrow on import.

### 5.4 There is a second PKCS#8 parser, for a reason, and with different rules

`mldsa/encoding.rs::from_pkcs8_der` walks the envelope itself, because
`PrivateKeyInfo::parse` accepts attributes and forms of the public key that RFC
9881 does not. `AnyPrivateKey::load` parses once, sees the OID, and gives the raw
bytes to the second parser. What a v2 envelope may look like is then decided per
key type in four places:

- RSA: v2 exactly if there is a public key.
- EC: v2 without a public key is fine.
- X25519: whatever the parser lets through.
- ML-DSA: v2 needs a public key, no attributes.

If `PrivateKeyInfo` recorded whether attributes were present and which tag the
public key had, each type could state its rule in one line and the second walk
would go. The duplicate has a real reason today, and the comment in `privkey.rs`
gives it. What keeps the two in step is only the tests of each.

### 5.5 The search for a blinder has no limit, unlike every other search

`invertible_blinder` (`rsa/private_op.rs`) loops until it finds a blinder that is a
unit. With a real key it ends at once. All other searches of this kind have a limit
and an error (key generation, scalars, Miller-Rabin bases, ML-DSA attempts), and
`rsa/keygen.rs` says why. The unchecked constructors of 4.6 accept tiny factors,
where this can spin for a while; I found no input for which it never ends. Each
round also takes a number from the shared counter. A limit with
`RetryLimitExceeded` would complete the rule. `rng::rfc6979` is likewise bounded
only by the reseed interval of its DRBG.

### 5.6 What a signature does about faults and randomness depends on the algorithm

RSA checks each result with the public key, twice in TLS. ML-DSA always mixes in
fresh randomness. ECDSA is deterministic (RFC 6979), unchecked, and has no way to
add randomness. Each choice is defensible, and none is written down as a choice.
`CPU.md` describes the RSA side. Deterministic ECDSA without a check is the case
that fault attacks are usually described for, so either a check in
`BoxedEcdsaPrivateKey::sign_prehash` or a line in `docs/security.md` under the
known trade-offs is due.

---

## 6. Ambient dependencies

### 6.1 RSA signing reaches for the operating system by itself

`sign_pkcs1v15` and `PssSpec::sign_with_public_salt` draw the blinding salt with
`ambient_salt()`, which calls the OS and falls back to zero. `CertSigner::sign`
uses them, and calls ML-DSA with a hard-wired `OsRng`. `Ps256Signer::sign` does the
same but has `sign_with_rng` beside it.

So issuing a certificate cannot be given an entropy source, although a TLS
connection can (`EntropySource`), and the fallback to a zero salt cannot be
exercised by a test, because the failure cannot be injected. `sign_pkcs1v15`
returns `Result` and could report the failure; it logs and goes on instead. The
result of an unlucky boot is thus different per path: with a source the signature
fails, without one it is made with weaker blinding.

Make the source a parameter everywhere and let `CertSigner` take one. Enforceable
by a textlint: no `OsRng` or `try_os_entropy` in `rsa/`, `ec/`, `mldsa/`, `mlkem/`
outside tests and `rsa/jose.rs`.

The doc of `rng::try_os_entropy` says its callers "sit inside infallible key
constructors". Keys hold no salt any more, and both callers return `Result`.

---

## 7. Shared state and locking

### 7.1 The blinding cache is guarded by convention

`BlindingCache` (`rsa/private_op.rs`) keeps a try-lock in one atomic and the
protected words in a `Vec<AtomicU32>` that anybody with `&self` can read or write.
`load`, `store`, `gather` and `take_locked` need the lock and do not ask for it.
`try_lock` returns a guard with no access to the data, so the guard and the data
meet only because `take` calls both in the right order. All of it is private to the
file and the one caller is correct.

`BlindingLock` could own the operations: move `load`, `store`, `gather` and
`take_locked` onto it, and the safety is structural. The crate requires `std`
(`lib.rs` says so), so `std::sync::Mutex::try_lock` around a plain
`Vec<BoxedUint>` would do the same without splitting limbs into halves. The module
doc presents "no `std::sync` lock" as a feature; the reason for it left with
`no_std`. A poisoned mutex can count as busy.

### 7.2 A panic in `refresh` releases a half-written cache

`uses_left` is zero until the refresh has stored everything, so the next caller
starts over. For the update path, `SLOT_A` is stored, then `SLOT_B`, then the count.
A panic between them would leave a pair that does not match. Nothing there is
expected to panic, and the public check catches a wrong result, at the price of 3.1
on every operation until the next refresh. Setting `uses_left` to zero first and to
the new value last would make it safe by order.

### 7.3 The cache's width is computed in two ways

The constructors use `BlindingCache::new(k.div_ceil(8))`, `Clone` uses
`mont.limbs()`. `take` returns `None` if the width does not fit the modulus, which
means the slow path for the life of the key and no message. They are equal for
every key the constructors build. Use `mont.limbs()` in both.

---

## 8. Unbounded growth

Nothing found that a peer can grow. Sizes are checked before numbers are built (RSA
and EC parsers), ML-DSA and ML-KEM inputs have exact lengths, and the searches of
key generation are bounded, except the one in 5.5.

One fixed cost is larger than it has to be. Every RSA private key allocates the
whole blinding cache on construction, 34 values of the size of the modulus: 8.5 KiB
for RSA-2048 and 34 KiB for RSA-8192. Keys without primes and multi-prime keys never
use it, and neither does a key loaded only to read its public half. Allocate on
first use.

---

## 9. Secrets in diagnostic output

Nothing found. The integer types, both Montgomery contexts, `BoxedRsaPrivateKey`
and `BoxedRsaCrt` have `Debug` impls that show widths, with tests.
`BoxedEcdsaPrivateKey`, `BoxedEcdhPrivateKey`, `X25519PrivateKey`,
`mldsa::PrivateKey` and the ML-KEM decapsulation keys have none. No error carries
key material.

What is missing is something that keeps it so: adding `#[derive(Debug)]` to
`X25519PrivateKey` would compile and print the scalar. A compile-time assertion
that these types do not implement `Debug`, or one redacting impl for all with a
test, would close it. `AnyPrivateKey` has the redacting form already.

---

## 10. Code that is no longer load-bearing

The crate was cut from purecrypto, which has more algorithms and builds without
`std`. `scripts/check_tls_features.py` guards against docs that name removed
features. The same has happened to code and to prose about algorithms, and nothing
looks for that.

### 10.1 Modular exponentiation on fixed-width integers has no production caller

`impl MontModulus` in `bignum/modpow.rs`: `pow`, `pow_bits`, `pow2`, `pow2_bits`,
`reduce`, `reduce_mont`, `pow_public`, `inv_prime`. I searched the crate, the other
crates and `devtools`. The only calls are in tests, where `inv_prime` and `pow`
serve as oracles for the field inversions. What production uses of `MontModulus` is
`new`, `to_mont`, `mont_mul` and `mul_mod` (P-256's scalar ring and the constants
of the curves). RSA runs on `BoxedMontModulus`. Of this file production needs only
the function `window`.

Also with callers only in tests: `MontModulus::{mont_sqr, sub_mod, limbs}` outside
`modpow.rs`, its `Zeroize` impl (whose comment describes "the fixed-width CRT path",
which does not exist), `Uint::reduce`, `BoxedUint::divrem` and
`BoxedMontModulus::sub_mod`.

The compiler cannot say so, because `bignum` is a `pub mod`. No crate in the
workspace uses `straumr_tls::bignum`. The brief is right that public items are not
dead for lack of a caller here. But a TLS crate that publishes a general big
integer library is a decision someone should make, and it costs: this code is
maintained, documented at length and audited as if signatures ran on it.

Suggested: make `bignum` `pub(crate)`, expose what the RSA key API needs
(`BoxedUint`, or byte slices in its place), and let `dead_code` report the rest,
then move what the tests need under `cfg(test)`. After that rustc enforces it. A
rough estimate from reading is several hundred lines including their own tests.

`SecretExponent` and `PublicExponent` stay useful either way.

### 10.2 The RSA padding layer is generic over one key type and avoids allocations that happen anyway

`rsa/emsa.rs` has three traits, `RawPublic`, `RawPrivate` and `PublicModulus`. Each
has exactly one implementor, in `rsa/key.rs`. They were for a key of fixed size
beside the "boxed" one. That key is gone.

The same goes for the buffers. `rsa/mod.rs` calls the module "Allocation-free:
works entirely in caller-supplied buffers". The callers are `vec![0; k]` in
`key.rs` and `pss.rs`, and `raw_public_in_place` builds `BoxedUint`s from the buffer
and writes back. So the caller-supplied scratch, the length checks that return
`InvalidLength` for the crate's own mistakes, the trait that writes the modulus as
bytes, and `ct_lt_be`, a second big-integer comparison over bytes (since
`BoxedUint::ct_lt` cannot be reached through the trait), all serve a property that
the module does not have.

Rewrite as plain functions on `BoxedRsaPublicKey` and `BoxedRsaPrivateKey`. The
`s < n` check becomes `s.ct_lt(&self.n)`.

### 10.3 "Boxed" no longer distinguishes anything

`BoxedRsaPublicKey`, `BoxedRsaPrivateKey`, `BoxedEcPublicKey`,
`BoxedEcdsaPrivateKey`, `BoxedEcdhPrivateKey`, `BoxedEcdsaSignature`,
`ec::boxed`, `derive_crt_boxed`, `miller_rabin_boxed`, `inv_mod_ct_boxed` and more
were named against const-generic siblings. There are none left except
`Uint` / `BoxedUint` and `MontModulus` / `BoxedMontModulus`. The prefix is in the
public API and says how the number is stored. AGENTS.md asks for renames of this
kind while the crates are new.

The test `ecdh_p256_matches_const_generic` (`ec/boxed.rs`) says it compares with
the const-generic implementation. It checks that two parties agree.

### 10.4 The generic P-256 engine, and point formulas written twice

`curve_params!` builds `P256_ENGINE`, a complete generic engine. Production uses it
for decoding a point (`is_on_curve`, `decompress`) and for its constants. All its
scalar multiplication on P-256 is for tests, as an oracle. That is a fair use, but
the code does not say that the P-256 instance is half a test tool.

The complete addition formulas for `a = -3` (Renes, Costello, Batina, algorithms 4,
5 and 6) are transcribed twice, in `ec/weierstrass.rs` (`add_complete`, `double`)
and in `ec/p256.rs` (`point_add`, `add_mixed`, `double`), step for step. Only the
field differs. A small `Field` trait would leave one transcription, and `CurveArith`
shows the crate knows how. `P256` as a struct holds only the constant `b` and is
built with `new()` for each operation; it could be a unit type.

### 10.5 `safegcd` supports sizes that only its tests use

`SafegcdModulus` is instantiated three times in production: the prime and order of
P-256 and the prime of curve25519, all of four limbs. P-384 and P-521 invert with
Fermat in `ec/weierstrass.rs`. The support for up to nine limbs, the closed-form
bound and its extra round, `MAX_FIELD_LIMBS` and arrays of ten limbs where five
would do ("the 256-bit path only pays the larger stack frame") serve tests alone.
The doc of `MAX_FIELD_LIMBS` in `ec/mod.rs` says the field inversion is sized by
it, which is true and has no reason.

Either use it: `p256.rs` claims about six times over Fermat for its order, and
P-384 is the preferred curve of the private profile. Or cut it to four limbs. This
is the one place where the dead generality is probably worth making live; I have not
measured it, and there is no bench for ECDSA or ECDH on P-384.

### 10.6 Constants of a curve are stored in a struct that already has them as a type

`Engine<C, L>` copies sixteen constants of `C: CurveParams` into fields, in a
`static`, while `mul` uses `C::P` directly for speed. Whether `add` uses `self.p`
and `mul` uses `C::P` is then a matter of habit. The engine could be a zero-sized
type over `C`.

### 10.7 The type-erased oracle

`weierstrass::oracle` (`Curve`, `AnyPoint`, about 230 lines under `cfg(test)`)
describes itself as what "the runtime-curve layers see". It was that; now only
tests see it, and it still wipes test scalars. A macro like `with_curve!` over the
generic functions would let the tests run on `Engine` itself.

### 10.8 Keys on the heap, arithmetic on the stack

EC keys and signatures are `BoxedUint`, and every operation converts with `narrow`
and `widen`. `narrow` cuts off high limbs silently and its doc says why that is
safe. This boundary is the reason for the second range check (1.15), and for the
`expect("validated nonzero scalar")` in `ecdsa::public_key`. A
`[u8; 66]`-backed or `Uint<9>` scalar with a private constructor would carry the
validation in the type. A larger change; I note it because three findings come from
it.

### 10.9 Prose about things that are not here

Each of these is read as a description of the crate:

- `bignum/montgomery.rs`: the constructors are "`new` directly, `new_secret` on a
  declassified bit". There is no `new_secret`.
- `bignum/mod.rs`, `modpow.rs`, `boxed.rs`, `boxed_montgomery.rs`: Diffie-Hellman
  groups, DSA nonces and `priv_bits`. Neither algorithm exists here.
- `modpow.rs`: "small no-`alloc` targets". The crate needs `std`.
- `boxed_montgomery.rs` and `montgomery.rs`: "the taint harness below" and "cannot
  declassify its scan for the taint harness". `ct/mod.rs` says there is none and
  that the markers do nothing.
- `ec/x25519.rs`, `ec/curve25519/point.rs`, `ec/p256.rs`: "NOT a variable-time
  extended-Euclidean inverse", against a function that is only a test oracle now.
  `derive_crt_boxed` explains why it does not use `inv_mod_boxed` ("fine for the
  one-time DER export"), which is under `cfg(test)`, and the export does not use it.
- `wycheproof/rsa.rs`: OAEP ciphertexts in `policy`, and a flag from those files.
  `with_mgf_digest!` is said to cover fewer digests than `with_digest!`; the two
  macros are identical, so one can go.
- `wycheproof/ec_agree.rs`: "The secp224r1 file's compressed point is the
  Tonelli-Shanks decompression", and "Under `x509` the named-curve OID is pinned
  too". Neither the file nor the feature exists.
- `signature_registry/mod.rs`: "≈10-20 entries" for a table of 27. Drop the number.
  The paragraph before it tells how two switches used to be, which 1.1 contradicts.
- `signature_registry/rsa.rs`: the block `const _` "keeps the `PssShake` bound in
  use". It asserts two literals of `emsa.rs` against themselves and exists so that
  an import is not unused. Delete both.
- `rsa/key.rs`, `boxed_montgomery.rs`: a redacting `Debug` is kept because removing
  it "would be a breaking change". These crates have no compatibility to keep.
- `ec/p256.rs`: "Defined without the table too, for its generator test" and "With
  the comb table, library code ..." describe a feature switch that is gone.
- `signature_registry/mod.rs` cites the IANA registry for the ML-DSA code points,
  `tls/codec/primitives.rs` cites the draft for the same ones.
- `ec/weierstrass.rs::decompress` has a sentence cut in half by an edit
  ("Verify the root before selecting its parity. (`y² == rhs`, ...").

`check_tls_features.py` could take a list of words that must not appear in the
crate outside NOTICE: `new_secret`, `DSA nonce`, `OAEP`, `secp224r1` in the harness,
`taint harness`. Crude, but the crate has shown that this kind of remainder comes
back with each import.

### 10.10 Tests and tools that nothing runs

- `microbench_field_ops` (`ec/p256_field.rs`) and `microbench_group_ops`
  (`ec/p256.rs`), both ignored. `devtools/bench` and `brokkr bench` are the
  instruments now, and AGENTS.md sends benchmarks there. Their instructions use
  raw `cargo`, which is blocked here. The bench suite has no ECDSA, ECDH or RSA
  signing, so the right end is a bench for those and then deletion.
- `rfc9881_local` (`mldsa/tests.rs`) reads
  `../../research/rscrypto/testdata/mldsa/rfc9881`, a gitignored checkout that is
  not in this tree. `rfc9881_encodings` already pins the same encodings by digest.
  Its three "inconsistent" key files are the only thing it adds, and those are
  covered by constructed cases. Delete it.
- `signing_trace` (Valgrind), `all_coefficients`, `decoder_mutations` and
  `rfc7748_iterated_million` are ignored, and no gate, workflow or release step
  names them. `docs/security.md` counts the first among the checks that exist
  today. `reference/releasing.md` would be the place to run them once per release.
- `registry_has_modern_entries` checks `find_by_id(x).id() == x` for five values.
  `registry_keys_are_unique_and_round_trip` does it for all.
- The Solinas kernel (`mod solinas`, `ec/p256_field.rs`) and `invert_chain` are
  former implementations kept as further oracles beside `MontModulus`. Three
  independent answers for one product are more than the other fields have.

### 10.11 Where tests live

`rsa/pkcs1.rs` and `rsa/fixtures.rs` look like production files and are
`cfg(test)`. `ec/ecdh.rs` is only tests, inside a second `cfg(test)`; the ECDH code
is in `ec/ecdsa.rs`. `rsa/mod.rs` mounts `tests/encoding.rs` as `encoding`, beside
the production module `codec`. `BoxedEcdhPrivateKey` has five `pub` methods under
`cfg(test)` between its production ones, so a reader takes for API what users do
not have. One convention (`mod tests;` in `tests.rs`) would let a script
check that no other file is all test.

---

## 11. What the code assumes about its host

### 11.1 Two tests assume the host

- `mldsa/memcheck.rs` runs `Command::new("valgrind")` directly. The rule
  `test-peer-resolution` looks only at `crates/*/tests/**`, and its pattern has no
  `valgrind`, so unit tests in `src/` are outside it. `mldsa/tests.rs` and
  `mlkem/tests.rs` do use `straumr_test_support`. `docs/test-environment.md` does
  not mention Valgrind. Widen the paths to `crates/*/src/**` and add the name.
- `from_pkcs1_der_rejects_oversized_primes_quickly` (`rsa/tests/boxed.rs`) asserts
  that debug code finishes in two seconds of wall time. On a loaded machine that is
  a false alarm. The property is "refused before any multiplication", which could
  be shown by counting, as `ct::barrier::count_masks` does for barriers.

### 11.2 The OpenSSL version is checked in two ways

`docs/test-environment.md` requires 3.6. `mldsa/tests.rs::openssl` parses
`openssl version` itself and requires 3.5. `mlkem/tests.rs` checks nothing and would
fail inside `pkeyutl`. The minimum belongs into
`straumr_test_support::require_peer("openssl")`, once.

No production code in scope reads files, the environment, the clock or the core
count. The CPU goes through `crate::cpu` tokens throughout.

---

## Vectors, converters and generated tables

### V.1 Three provenance rules for four sets of vectors

| Set | Converter | Input pinned | Output pinned |
|---|---|---|---|
| ML-DSA | `testdata/mldsa/convert.py` | `sources.sha256`, checked | SHA-256 in `mldsa/vectors.rs` |
| Wycheproof | `tools/wycheproof/convert.py` | no; writes the commit into the header | count of cases only |
| ML-KEM ACVP | none, copied (NOTICE) | commits in NOTICE | count of lines |
| `ec-explicit`, PEM fixtures | none | a comment | no |

An edit to an expected value in a Wycheproof file changes no count. A test would
most likely fail, but the edit could as well be made to let one pass, and nothing
marks it. All files name the same upstream commit; nothing checks that either.

Do for all what ML-DSA does: one `testdata/SHA256SUMS`, checked by a script in
`brokkr check`, and the Wycheproof commit pinned in the converter and compared with
the checkout, where it now records whatever `HEAD` is. The converters should live in
one place; one is in `tools/`, one inside the data it writes. `convert.py` for
Wycheproof also does not notice a dirty checkout.

### V.2 Nothing says that every vector file is used

`INCLUDE` in the converter, the files in `testdata/wycheproof/`, and the names in
`src/wycheproof/*.rs` are three lists kept by hand. Reading them side by side, the
public-key files are all used. But dropping a line from the array in
`pss_verify`, or never adding one, leaves a file that no test opens and a green
gate. A script check that each `*.txt` stem occurs in `src/wycheproof/` and in
`INCLUDE` is a few lines. (The symmetric files belong to another hunter; the check
would cover them.)

### V.3 An undecided case would pass either way

`run_with` lets an `acceptable` case pass either way unless the caller tightens it.
RSA, ECDH and X25519 do. `ecdsa_file` and the ML-KEM suites use `check` or
`check_at_every_level`, which do not. Their files have no `acceptable` case at the
pinned commit, so nothing is loose today, and a refresh of the vectors could change
that without a word. For ECDH, `ecdh_strict` returns `None` for flags it does not
know. Requiring a strictness function from every caller, or failing on an
`acceptable` case that nobody decided, settles it.

### V.4 The big tables are checked; how to make them differs

- P-256: `gen_p256_gen_table` prints, `gen_table_matches_computed` re-derives on
  every run.
- edwards25519: `gen_ed25519_base_table` prints, `base_table_matches_computed`
  re-derives with separate formulas, including that entries are canonical.
- P-384: `generate_p384_table` prints, `table_and_every_signed_gather` re-derives.

That is the right shape, and I have nothing against the checks. The instructions
have drifted: P-256 and edwards25519 say `cargo test --release ... -- --ignored`
and `cargo fmt` (in the tests and in both table headers), which AGENTS.md forbids
and the harness blocks; P-384 says `brokkr test` and `brokkr fmt`. Two of three ask
for pasting between header and end of file. One generator that writes the three
files, as `public_suffix_list.py` does for its table, would be better. A textlint on
`cargo test|cargo fmt` in `crates/**/*.rs` would have found the drift.

ML-KEM's `ZETAS` in `mlkem/poly.rs` is 128 typed numbers with no generator. ML-DSA
computes its table at compile time from the root of unity, in twenty lines. The same
would do here. Today the table is covered by the NTT tests and known answers.

### V.5 SplitMix64 is implemented ten times

As a function in `bignum/boxed.rs`, `boxed_montgomery.rs`, `montgomery.rs`,
`modpow.rs`, `ifma.rs`, `ec/boxed.rs` and `ec/weierstrass.rs`, as a struct in
`bignum/safegcd.rs` and `ec/p256_field.rs`, and inline in `ec/x25519.rs`.
`bignum/inverse.rs` has another generator of its own. `lib.rs` has a `test_util`
for this, with the hex decoders in it. A textlint on the constant
`9e37_?79b9_?7f4a_?7c15` with one owner would hold it.

### V.6 Curve names are mapped twice in the harness

`curve_id` in `wycheproof/ec_agree.rs` and `curve_of` in `wycheproof/ecdsa.rs`. The
first is public and does the job of the second.

---

## Other things noticed

- **Multi-prime keys lose primes.** `BoxedRsaPrivateKey::primes` returns `(p, q)`,
  also for a key with three or more, and nothing public tells that there are others.
  A caller who rebuilds a key from the accessors gets one that cannot sign. The doc
  does not mention it. `num_primes` exists for tests only.
- **`MontModulus::to_mont` checks its precondition in debug builds only.** It is a
  public function and `x < N` is the caller's duty, which the doc says. If `bignum`
  stays public this should be an assertion or a reduction.
- **`RsaPolicy` accepts nonsense.** All fields are public: `min_bits` above
  `max_bits`, or `max_primes` below 2, which the private parser answers with
  `PrimeCount` for each key. A constructor that checks once would turn it into one
  refusal where the policy is made.
- **`Ps256Verifier::new` takes the key by value** and re-checks what
  `subject_public_key` has checked, by design. Fine; only the size limit (16384) is
  above that of the policy (8192), so a certificate that TLS refuses can still
  verify a PS256 token.
- **Two small checks repeat in TLS signing.** After the private operation has
  checked its result with the public exponent, `SigningKey::sign` verifies the whole
  signature again. The comment gives the reason. For RSA it costs a second public
  operation, which is cheap.
- **`rsa/key.rs`** has a `use super::RsaPolicy;` in the middle of the file, and
  `ec/boxed.rs` a constant above its imports. rustfmt does not mind.

---

## What could be enforced, collected

Compile time:

- a row per algorithm in `registry!`, no wildcard on `AlgorithmId` (1.1)
- `assert!` that the P-256 prime is that of the curve table (1.12)
- `bignum` as `pub(crate)`, so `dead_code` sees it (10.1)
- `Zeroizing` as the return type of every private key export (5.2, 5.3)
- `PemLabel`, SHAKE constructors with fixed rates, a salt type for signing
  (1.5, 1.8, 4.7)
- secret key types that provably lack a printing `Debug` (9)

Text rules in `brokkr.toml`:

- primitives do not name `signature_registry` or `tls` (1.6)
- `black_box` as a barrier only in named files (1.13)
- `map_err(|_|` in key parsers needs a marker (4.3)
- no `OsRng` or `try_os_entropy` in primitives (6.1)
- `straumr-tls` reports only `Tls*` events (3.2)
- OID arcs only in the table (1.11), SplitMix64 only in `test_util` (V.5)
- no `cargo test` or `cargo fmt` in source comments (V.4)
- `test-peer-resolution` for `crates/*/src/**` too, with `valgrind` (11.1)

Scripts:

- checksums of `testdata`, and every vector file used by a test (V.1, V.2)
- a list of removed algorithms and functions that prose may not mention (10.9)

Tests:

- an event for a CRT fault (3.1)
- one malformed signature per family gives the documented alert (4.1)
- an unsupported curve gives one error on every path (4.2)

Not enforceable by machine: whether a new constant or helper repeats one that
exists (1.13 to 1.16), and whether a comment still describes the reason for the code
(most of 10.9).
