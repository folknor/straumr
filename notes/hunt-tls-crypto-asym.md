# Structural hunt: tls-crypto-asym

Scope: `crates/straumr-tls/src/{bignum,ec,rsa,mlkem}/`, their CPU dispatch, and how they use
the symmetric layer. This is a reading only. I ran no builds or tests. Line numbers are as of
the tree at `0782f60`.

I read these closely: `ec/{mod,curves,boxed,boxed_curve,registry,x25519}.rs`, the top of
`ec/weierstrass.rs` (its trait surface), `rsa/{mod,keys,encoding,digest_info,registry}.rs`, the
validation, public-key and encoding parts of `rsa/boxed.rs`, `mlkem/mod.rs` and the item lists of
`mlkem/{kem,indcpa}.rs`, and the dispatch predicates in `bignum/ifma.rs`,
`ec/curve25519/ifma.rs` and `cpu.rs`. I only skimmed or grepped `ec/p256*.rs`,
`ec/curve25519/{point,field}.rs`, `ec/ed25519.rs`, `bignum/{safegcd,modpow,montgomery,
boxed_montgomery}.rs`, `rsa/emsa.rs` and `mlkem/poly.rs`. No finding below depends on their
internals.

Findings are tagged **[BUG]** (behaviour is wrong or the sites disagree today), **[DRIFT]**
(the sites agree today, and only care keeps them that way), **[TYPE]** (a primitive where a type
belongs) or **[STRUCT]** (the code is organised in the wrong shape).

---

## 0. Headline

There are three big moves. Each closes a set of the findings below.

1. **One curve descriptor.** Make `CurveId` own every fact about a curve: its order bits,
   field and order lengths, OID, TLS `NamedGroup`, natural hash, TLS signature scheme and
   arithmetic backend. Delete `BoxedCurve`, which is a single-variant enum that serves no
   purpose. Today those facts are spread over nine or more `match curve` sites in five modules.
   One of them spells P-521 as the raw `NamedGroup(25)`.
2. **One SPKI and key-acceptance path.** The question "is this an acceptable RSA / EC /
   Ed25519 public key in an SPKI" is answered independently in at least seven places, and
   they already disagree on RSA size bounds and on strictness. The registries should take a
   parsed `AnyPublicKey` only. `verify(spki)` should become `parse once, then verify_key`.
   The `SignatureAlgorithm` impls should leave the primitive modules.
3. **One ECDSA, and one RSA key family.** ECDSA signing, verification and RFC 6979 exist twice:
   once generically over `dyn Curve` and once for P-256 in `ec/boxed.rs::fixed`. RSA public
   keys exist twice, as `RsaPublicKey<LIMBS>` and `BoxedRsaPublicKey`. Each pair has its own
   validator, error type and public operation. The fast path should sit behind the
   curve/arithmetic trait, not beside the protocol code. The const-generic RSA keys should be
   a thin typed view, or deleted.

---

## 1. Axes that should be types

### 1.1 [TYPE][DRIFT] The hash axis is spelled three ways and can be paired wrongly
- The registry macros take `$digest:ty` and `$pss_hash:expr` as **independent** arguments:
  `rsa/registry.rs:227-299` (`rsa_pss_entry!`). Nothing stops `Sha384` being paired with
  `PssHash::Sha256`. The entry would then hash with one digest and check the salt length and
  key restriction against another.
- `verify_pss_with_params` (`rsa/registry.rs:174-199`) maps the runtime enum `PssHash` back
  to a generic type with a hand `match`.
- `PssHash::output_len` (`x509/pubkey.rs:46`) restates `Digest::OUTPUT_LEN` as the literals
  32, 48 and 64.
- `Pkcs1Digest::DIGEST_INFO_PREFIX` (`rsa/digest_info.rs`) hard-codes DER bytes that contain
  the same SHA-2 OIDs `x509::oid` already holds.

**Fix:** add a `HashId` enum (in `hash/`, owned by sym) plus `trait HashAlg: Digest { const ID:
HashId; }`. Derive `output_len`, the OID and the DigestInfo prefix from `ID`, and build the
prefix in a `const fn` from the OID. The macros then take only `$digest:ty`, and `$pss_hash`
becomes `<$digest as HashAlg>::ID`. One runtime-to-generic dispatch (`with_hash!(id, |D| ...)`)
should replace each hand-written `match` over `PssHash`.

### 1.2 [TYPE] TLS signature schemes and registry ids travel as `u16` and `&str`
`SignatureAlgorithm::tls_schemes() -> &'static [u16]`, `id() -> &'static str`, the literals
`&[0x0403]` and so on in `ec/registry.rs:316-390` and `rsa/registry.rs:315-430`, and
`find_by_tls_scheme(0x0403)`. A `SignatureScheme` newtype already exists in the TLS layer
(`tls/crypto/sign.rs:54` uses `SignatureScheme::ECDSA_SECP256R1_SHA256`). The registry should
return it, and ids should be an enum. As things stand, a typo in an id string surfaces only as
a `None` from `find_by_id` at run time.

### 1.3 [TYPE] `BoxedEcdsaSignature` does not know its curve
`ec/boxed.rs:64` holds bare `r, s`, and every encoder takes the curve again:
`to_der(curve)`, `to_bytes(curve)`, `r_bytes(curve)`, `s_bytes(curve)`. There are two parsers,
`from_der` and `from_der_for_curve`. The doc on `enc_len` (`ec/boxed.rs:28-36`) says outright
that a signature "parsed for one curve and re-encoded for a narrower one" is a real state, and
the encoders widen to stay total. Binding the curve at parse or sign time (`Signature { curve,
r, s }`, with `r, s < n` proven at construction) removes the widening hack, the second parser
and the `in_range` re-checks in both verify paths (`ec/boxed.rs:478` and `:497`).

### 1.4 [TYPE] ECDH keys borrow the ECDSA public-key type, and shared secrets are bare buffers
- `BoxedEcdhPrivateKey::diffie_hellman(&self, peer: &BoxedEcdsaPublicKey) -> Result<Vec<u8>, _>`
  (`ec/boxed.rs:1152`). The peer key's type is "ECDSA". The returned secret is a plain
  `Vec<u8>` that is not zeroized: the generic path at `:1170` returns
  `x.to_be_bytes(..)` straight out, and the P-256 path wipes its stack copy but returns
  `out.to_vec()` unwrapped.
- `X25519PrivateKey::public_key() -> [u8; 32]` and `diffie_hellman(&self, peer: &[u8; 32])`
  (`ec/x25519.rs:243-263`) bypass the `X25519PublicKey` newtype defined twenty lines below.
  The free function `x25519(scalar: &[u8;32], point: &[u8;32])` (`:55`) lets the two arguments
  be swapped without any type error.
- ML-KEM returns `[u8; SHARED_SECRET_BYTES]`.

**Fix:** add one `SharedSecret` (zeroizing, fixed or bounded length) that all three key
agreements return, so the hybrid key-share combiner gets a single input type. Add
`EcPublicKey` as the point type that both ECDSA and ECDH use, and use `X25519PublicKey` in the
signatures.

### 1.5 [TYPE] ML-KEM parameter sets are loose const generics and literals
- `kem::keygen::<3, 2>`, `kem::encaps::<3, 2, 2, 10, 4>`, `kem::decaps::<3, 2, 2, 10, 4>`,
  `kem::ct_bytes(3, 10, 4)`, `kem::ek_bytes(3)` (`mlkem/mod.rs:47-51, 122, 145, 261`).
- `384 * 3` appears as a literal three times (`:124, :132, :173`).
- `const POLYBYTES_LOCAL: usize = 384` at `:290` shadows `indcpa::POLYBYTES`.
- `kem.rs:28 MAX_CT_BYTES = 1568` is ML-KEM-1024's size, kept for a parameter set that does
  not exist.

Five positional `usize` generics are an invitation to transpose `ETA1`/`ETA2` or `DU`/`DV`.
**Fix:** `trait ParamSet { const K, ETA1, ETA2, DU, DV; }` with `struct MlKem768;`. The sizes
become associated consts. `kem`/`indcpa` take `<P: ParamSet>`, and the 384-byte offsets come
from `P`.

### 1.6 [TYPE] CPU-feature proof is a `bool`, rechecked by `assert!`
`bignum::ifma::supported() -> bool` (`bignum/ifma.rs:75`). `ifma::run` and `pow_public_u64`
then `assert!(supported())` (`:261`, `:303`), and the call sites in
`boxed_montgomery.rs:158,177` re-ask. `curve25519::ifma::supported()` (`ec/curve25519/ifma.rs:64`)
is a separate `bool`. **Fix:** a zero-sized token (`struct Ifma52(())`, constructed only by
`Ifma52::detect() -> Option<Self>`) that the `#[target_feature]` entry points take by value.
"Called the kernel without the feature" then becomes unrepresentable, and the token can be
cached in `IfmaModulus` instead of being re-queried. See also §2.6.

### 1.7 [TYPE] Unvalidated RSA public-key constructor is `pub` and panics on even `n`
`BoxedRsaPublicKey::new(n, e)` (`rsa/boxed.rs:917`) is public, does no validation, and panics
on an even or zero modulus inside `BoxedMontModulus::new`. The checked `try_new` and
`try_new_with_policy` are `#[cfg(test)]`, so a downstream crate **only** has the panicking
constructor. The const-generic `RsaPublicKey::new` (`rsa/keys.rs:109`) returns `Option` but
also skips the exponent and size checks. **Fix:** make the checked constructor the public one
and the unchecked one `pub(crate)`. Better still, add a `ValidatedRsaPublicKey` that only the
parsers and the checked constructor can mint.

### 1.8 [TYPE] Failures that flatten to prose or to one variant
- The EC registry maps every `ec::Error` to `x509::Error::Malformed` or `Verification`
  (`ec/registry.rs:70, 125-127, 171-173`). "Point not on curve" (`InvalidInput`) and "bad
  encoding" (`Malformed`) become the same thing.
- The RSA parsers return `der::Error::Malformed` for key-policy rejections
  (`rsa/boxed.rs:1686-1687`, `rsa/encoding.rs:110-134`). The checked constructor returns
  `rsa::Error::InvalidLength` / `InvalidKey` for the same verdicts. A caller cannot tell
  "a 20000-bit modulus was refused by policy" from "the DER was truncated". This matters for
  the operator-facing "key too large or too small" diagnostics that `RsaPolicy` exists to
  produce.
- **Fix:** add a `KeyRejected { reason: KeyRejectReason }` (ModulusBits { bits, policy },
  Exponent, EvenModulus, NotOnCurve, ...) carried through `x509::Error` unchanged.

### 1.9 [TYPE] Single-variant `BoxedCurve` makes impossible states look possible
`BoxedCurve(Repr::Named(CurveId))` (`ec/boxed_curve.rs:13-18`) has exactly one variant, yet:
- `id()` returns `Option<CurveId>`.
- Every key exposes both `curve()` (`.expect("only named curves are supported")`) and
  `named_curve() -> Option<CurveId>` (`ec/boxed.rs:454-461, 564-571`).
- `cofactor_is_one()` is always `true`, `accepts_point()` ignores its arguments and returns
  `true`, and `x_mod_n` has a dead long-division branch.
- The doc comments describe custom curves with cofactors, a subgroup check and a `from_params`
  that do not exist (`ec/boxed_curve.rs:78-114, 244-249`; `ec/boxed.rs:102-103, 410-411`).
- Callers handle the phantom `None`. For example, `tls/pki/verify.rs:120-124` maps it to
  `0` bits.

**Fix:** delete `BoxedCurve`. Keys hold `CurveId`. Explicit-parameter parsing becomes
`CurveId::from_ec_parameters_der`, which already returns only a named curve via
`match_named`.

### 1.10 [TYPE] Secret-vs-public exponent is chosen by method name
`MontModulus::pow_public` vs `pow` and `BoxedMontModulus` `pow_public*` vs constant-time
`pow*`: the caller picks the timing class by which method it calls. I found no misuse. A
`Public<T>` / `Secret<T>` wrapper on the exponent argument would make a wrong choice a compile
error. This is lower priority than the items above.

---

## 2. Decisions made in more than one place

### 2.1 [BUG] "Is this RSA modulus size acceptable?" – four answers, which disagree
| Site | Lower | Upper |
|---|---|---|
| `RsaPolicy::DEFAULT` (`rsa/mod.rs:53-62`) used by every boxed parser | 1024 | **16384** |
| `tls/pki/verify.rs:116` `check_key` | `policy.min_rsa_bits` | **8192** (literal) |
| `SignaturePolicy::permits` (`signature_registry.rs:347, 376`) | `min_rsa_bits` | none |
| `rsa_bits` probe (`rsa/registry.rs:155-167`) | none | none |

- A 12288-bit key parses (`RsaPolicy`) and passes `SignaturePolicy::permits`, but
  `check_key` refuses it.
- The doc on `rsa_bits` promises "`None` when this entry would not accept the key at all, so
  the key-size policy hook agrees with `verify`". In fact it returns `Some(20000)` for a
  modulus that `verify` rejects through `from_pkcs1_der` (DEFAULT `max_bits`). The direction
  is safe today: the probe is more permissive and verify still fails. But nothing enforces it.

**Owner:** `RsaPolicy` should be the single structural bound, with
`SignaturePolicy` carrying its own floor *and* referencing `RsaPolicy` for the ceiling. Delete
the 8192 literal. `rsa_bits` should run the same `check_modulus_size(policy)`.

### 2.2 [BUG] `verify(spki)` and `verify_key(&AnyPublicKey)` are two acceptance paths
Every registry entry implements both (`ec/registry.rs:203-216`, `rsa/registry.rs:210-217,
247-294`).
- `verify(spki)` re-parses the SPKI with its own walker (`ecdsa_spki_curve`,
  `parse_ed25519_spki`, `rsa_spki_key_der`) and, for RSA, always under
  `RsaPolicy::DEFAULT` (`parse_rsa_spki` → `from_pkcs1_der`).
- `verify_key` takes an `AnyPublicKey` that may have been parsed under `RsaPolicy::LEGACY`
  (`x509/cert.rs:720` `subject_public_key_with_rsa_policy`).

**They disagree today:** a 512-bit key under a LEGACY-parsed `AnyPublicKey` verifies through
`verify_key` but fails through `verify` on the same bytes. The tests in `ec/registry.rs:556-640`
(`spki_trailing_junk_rejected` and similar) are exactly the pairwise-agreement kind: they cover
the trailing-junk drift they were written for and nothing else.

**Owner:** one `AnyPublicKey::from_spki_der_with(policy)`. `SignatureAlgorithm` keeps only
`verify_key` (and `_with_params`). A default `verify(spki)` parses once and delegates. The
`rsa_modulus_bits` and `ec_curve_bits` probes become methods on `AnyPublicKey`
(`modulus_bits()` / `curve()`), so they read the same parsed value.

### 2.3 [BUG][DRIFT] "What is a well-formed SPKI / AlgorithmIdentifier for key type X?" – seven walkers
- `x509/pubkey.rs:401-460` `AnyPublicKey::from_spki_der_with_rsa_policy`: the canonical one.
- `ec/registry.rs:45-64` `ecdsa_spki_curve`, whose comment says "mirrors
  `x509::pubkey::from_spki_der`".
- `ec/registry.rs:131-147` `parse_ed25519_spki`.
- `rsa/registry.rs:66-85` `rsa_spki_key_der`.
- `rsa/boxed.rs:1736-1753` `BoxedRsaPublicKey::from_spki_der_with_policy`.
- `rsa/encoding.rs:205-219` `RsaPublicKey::<L>::from_spki_der`.
- `x509/cert.rs:666-678` `Certificate::public_key::<LIMBS>`. **Outside scope, but it is a
  bug:** it reads the algorithm OID and ignores the parameters (no `read_null`, no
  `algid.finish()`), and it never `finish()`es the SPKI sequence. Trailing junk after the
  BIT STRING and a missing or garbage NULL parameter are both accepted. Every other walker
  rejects them. `verify_signature::<LIMBS>` (`:688`) then verifies with that key, outside
  `SignaturePolicy`.

The `id-ecPublicKey` OID is also duplicated as a local constant, `ec/boxed.rs:19`
`EC_PUBLIC_KEY_OID`. Its comment says "`ec` cannot depend on `x509`", which is false:
`ec/curves.rs:120` and `ec/registry.rs:40` already import `crate::x509::oid`. The same goes
for `ed25519.rs:32 ED25519_OID` and `x25519.rs:290 X25519_OID`. **Owner:** `x509::pubkey` (or a
new `spki` module under `der`/`pki`). Primitives expose `from_sec1` / `from_pkcs1_der` /
`from_bytes` for the inner key only, and never walk an SPKI.

### 2.4 [DRIFT] Curve facts restated outside `CurveId`
| Question | Sites |
|---|---|
| Order bits | `ec/registry.rs:92-98` (`curve_order_bits`, with a pairwise test at `:451`); `tls/pki/verify.rs:120-124` (repeats the literals, `_ => 0`) |
| Widest order length | `ec/boxed.rs:665` `MAX_ORDER_LEN = 66` (pairwise test at `:670`). The comment claims "curve parameters are not `const`", but `CurveId::params()` **is** a `const fn` (`ec/curves.rs:35`) and contains `order_len`, so this can be a `const` fold over `ALL` |
| Field/order byte lengths | `Params.field_len/order_len` literals (`curves.rs:44-83`), checked against `p`/`n` by a test |
| Natural hash for a curve | `x509/signer.rs:181-183` (OID) and `:215-217` (sign); `tls/crypto/sign.rs:301-302` and `:377-378`; `tls/conn/server12.rs:1813-1814`. That is five matches. |
| Curve → TLS scheme | `tls/crypto/sign.rs:54-56`; also the `strict_ecdsa_entry!` table in `ec/registry.rs:316-339` |
| Curve → TLS NamedGroup | `tls/conn/client12.rs:613-615`, where P-521 is the magic `NamedGroup(25)` |
| Curve → OID | `curves.rs:119-126` (fine, that is the owner) |

None of these disagree yet. **Owner:** `CurveId` (or a `const CurveInfo` table indexed by it):
`order_bits`, `order_len`, `field_len`, `oid`, `named_group`, `natural_hash: HashId`,
`tls_scheme`. All of them are `const`, so every pairwise test can become a `const` assertion
or disappear. `sign_with_natural_hash(&key, msg)` should exist once, so the five
`match curve { P384 => sign::<Sha384> ... }` sites go away.

### 2.5 [DRIFT] "Which arithmetic backend serves this curve?" is decided per operation
`ec/boxed.rs` asks `curve.id() == Some(P256)` independently in four operations:
`derive_public_key` (`:374`), `verify_prehash` (`:473`), `sign_prehash_inner` (`:609`) and
`diffie_hellman` (`:1156`). A fifth operation added later (decompress, say, or a new
scalar-mul consumer) silently takes the generic path for P-256. Separately,
`CurveId::curve()` (`curves.rs:91`) returns the *generic* `Engine` for P-256. So "the P-256
engine" means two different objects depending on which entry point is used. **Owner:**
`CurveId::curve()` returns the dispatching backend. Make `p256::P256` implement the same
arithmetic trait (see §3.2), so the protocol code never branches on the curve id.

### 2.6 [DRIFT] CPU feature sets: predicate vs `#[target_feature]` strings
- `bignum::ifma::supported()` checks `avx512ifma` (`bignum/ifma.rs:75`), and its kernels
  declare `avx512f` or `avx512f,avx512ifma` (`:311-679`).
- `curve25519::ifma::supported()` checks `avx512ifma && avx512vl` (`ec/curve25519/ifma.rs:64-74`),
  and its kernels declare `avx512f,avx512vl,avx512ifma`.
- The predicate and the attribute strings are two statements of one fact, and only a reviewer
  keeps them in step. `cpu.rs:146-149` deliberately forces `avx512ifma ⇒ avx512f`, which is
  what makes the bignum pair correct today.

**Owner:** the token type in §1.6, defined in `cpu.rs` (sym scope). One token per feature
set, with a constructor that checks exactly the list in a single `const FEATURES: &str`. Each
kernel's doc and `debug_assert` refer to that const.

### 2.7 [DRIFT] RSA public-key validity is decided twice, and the copies are already uneven
- `rsa/boxed.rs:739-767` `check_modulus_size(policy)` + `validate_public_exponent(policy)`.
- `rsa/encoding.rs:100-135` `validate_public_exponent` + `validate_modulus_width` for
  `RsaPublicKey<L>`. It hard-wires `RsaPolicy::DEFAULT.max_exponent_bits` and `.min_bits`, takes
  no policy, and has no `max_bits` (the fixed width supplies it implicitly). Its doc says
  "Mirrors the boxed-key validator".
- `rsa/boxed.rs:877-882` `keygen_exponent_ok` (test) restates the exponent rule a third time.

**Owner:** one `RsaPublicParams::validate(n, e, policy)` in `rsa/`. The fixed-width parser
should go through the boxed parser and then narrow, as the private key already does
(`encoding.rs:249-251`).

### 2.8 [DRIFT][BUG] PKCS#8 envelope acceptance – five parsers, three answers
- EC: version `0` or `1`, outer `[0]` attributes skipped, `[1]` publicKey checked
  (`ec/boxed.rs:949-1006`).
- Ed25519 / X25519: `ed25519::read_pkcs8_header` + `check_pkcs8_public_key`, v1/v2
  (`ec/x25519.rs:308-337`).
- RSA boxed and fixed: **version `0` only** (`rsa/boxed.rs:2055`, `rsa/encoding.rs:300`). An
  RFC 5958 v2 `OneAsymmetricKey` RSA key is rejected while the same envelope around EC is
  accepted.
- `x509/privkey.rs:113` dispatches on the OID with its own `Pkcs8ReadOptions`.

**Owner:** one `der::pkcs8::PrivateKeyInfo::parse(der) -> { version, alg_oid, alg_params,
private_key, public_key: Option }` (wiping as it goes). Each key type supplies only the inner
decoder and the "public key matches" check. `read_pkcs8_header` living in `ed25519.rs`, and
being called from `x25519.rs`, is a sign that it has no home.

### 2.9 [DRIFT] RFC 6979, `bits2int`, `in_range` and the ECDSA equations, twice
- Generic: `ec/boxed.rs:112-223` (`bits2int`, `generate_k`), with the sign and verify
  equations at `:617-658` and `:490-515`.
- P-256: `ec/ecdsa.rs:16-90` (`bits2int`, `in_range`, `generate_k` over `Uint<4>`), with the
  sign and verify equations again in `ec/boxed.rs::fixed` (`:306-369`).

These are two implementations of the same RFC, and each one's `r == 0` / `s == 0` handling and
nonce retry loop is separately responsible for being right. They are held together by the
RFC 6979 KAT vectors only. **Owner:** one ECDSA generic over the arithmetic trait (§3.2).

### 2.10 [DRIFT] ML-KEM encapsulation-key modulus check, twice
`MlKem768EncapsKey::from_bytes_validated` (`mlkem/mod.rs:287-299`) and the embedded-ek check in
`MlKem768DecapsKey::from_bytes_validated` (`:191-200`) each loop `for i in 0..3` over 384-byte
chunks. The decaps version should call the encaps check on the slice.

### 2.11 [DRIFT] "Does this OID name a supported curve?"
`CurveId::from_named_curve_oid` (`curves.rs:129`) is the owner. `BoxedCurve::from_der`
(`boxed_curve.rs:177-183`) and `ecdsa_spki_curve` both call it. That part is fine. But the
explicit-parameter path (`match_named`, `boxed_curve.rs:121-142`) compares freshly built
`BoxedUint`s on every call, for every curve, where comparing `params()` hex would do. This is
minor.

---

## 3. Structure

### 3.1 [STRUCT] Signature-registry impls live inside the primitive modules (wrong dependency direction)
`ec/registry.rs` (661 lines) and `rsa/registry.rs` (1130 lines) implement
`crate::signature_registry::SignatureAlgorithm`. To do so they import `x509::{AnyPublicKey,
Error, PssParams, PssRestriction, SignatureParams, oid}` and `der::Reader`, and they encode TLS
code points. The primitives therefore depend on X.509 and TLS vocabulary, and the
RFC 4055 key-restriction logic (`check_pss_restriction`) sits in `rsa/`. **Move:** both
registries go to `signature_registry/{ec,rsa}.rs`, or under `x509/`. Then `ec/` and `rsa/`
depend on `bignum`, `hash`, `ct`, `rng` and `der` (for their own key formats) only. This is
also the prerequisite for §2.2 and §2.3.

### 3.2 [STRUCT] The `dyn Curve` boundary sits at the wrong layer
`weierstrass::Curve` (`ec/weierstrass.rs:1021-1088`) is a `dyn` trait whose every method takes
and returns `BoxedUint`. The stack `Engine<L>` narrows on the way in (`narrow_scalar`, `from_any`)
and widens on the way out (`to_any`), allocating per call. Two consequences follow:
- The fast P-256 code cannot be "another `Curve`" without paying the boxing, so it was
  bolted on beside the protocol in `boxed.rs::fixed`, which produced §2.5 and §2.9.
- `mul_mod_n`, `add_mod_n` and `invert_scalar` are ECDSA scalar-field operations hung on a
  group trait.

**Target shape** (the same one as `ed035df`'s single TLS 1.2 record layer): a static trait
`CurveArith { type Fe; type Scalar; fn mul_generator; fn mul_double_vartime; ... }`,
implemented by `Engine<P256Params,4>`, by `p256::P256` (the fast one), and by P-384/P-521. One
`ecdsa::<C: CurveArith>` sign, verify and RFC 6979, plus one `ecdh::<C>`. The runtime choice
is a single `match CurveId` at the key boundary (`EcKey { P256(Key<P256>), P384(..), P521(..) }`),
not a vtable on every field multiply. The generic-vs-fast differential tests stay, as tests of
two `CurveArith` impls against each other.

### 3.3 [STRUCT] Two RSA public-key families with separate public operations
`RsaPublicKey<LIMBS>` (`rsa/keys.rs`) has its own `MontModulus<LIMBS>` and `raw()` via
`pow_public`. It takes no IFMA path, has its own `RawPublic` impl, its own validator (§2.7) and
its own SPKI parser (§2.3). The private half was already collapsed into a "typed view over a
`BoxedRsaPrivateKey`" (`keys.rs:5-7`), but the public half was not. Production users are
`x509/cert.rs:66-699` (the fixed-width cert builder and `verify_signature::<LIMBS>`) and
`x509/identity.rs:17`. **Move:** delete `RsaPublicKey<L>` / `RsaPrivateKey<L>` and port
`cert.rs`'s typed helpers to the boxed keys. If a compile-time width is wanted for tests, make
`RsaPublicKey<L>` a `struct(BoxedRsaPublicKey)` view as the private key already is. With that,
`rsa/encoding.rs` (964 lines) shrinks to almost nothing.

### 3.4 [STRUCT] `rsa/boxed.rs` is 3984 lines doing five jobs
These are: the key types and Drop/zeroize (`:29-163`), CRT, blinding and the private op
(`:168-730`), key validation (`:739-870`), sign/verify API (`:903-1660`), PKCS#1/SPKI/PKCS#8
codecs (`:1667-2150`) and about 1830 lines of tests. **Split:** `rsa/key.rs` (types +
validation), `rsa/private_op.rs` (CRT, Garner, blinding: it shares state with `blinding.rs`,
which should merge in), `rsa/codec.rs` (PKCS#1/PKCS#8 only, with SPKI going to §2.3's owner),
and tests in `rsa/tests/`. The PSS method set also explodes combinatorially:
`verify_pss`, `_mgf`, `_with_salt_len`, `_with_salt_len_mgf`, `_any_salt`, `_any_salt_mgf`,
`_shake`, `_shake_with_salt_len`, `_shake_any_salt`, and the same on the sign side
(`:989-1087, 1540-1617`). Replace them with one
`verify_pss(&self, msg, sig, &PssSpec { hash: HashId, mgf: Mgf, salt: SaltLen })`, where
`SaltLen = Exact(n) | DigestLen | Any`. That is the typed form of the `Option<u32>` /
`u32::MAX` sentinel that `check_pss_restriction` uses (`rsa/registry.rs:115`).

### 3.5 [STRUCT] Helpers in the wrong module
- `ec/mod.rs:39-71` `uint_from_be_hex` and `:80-92` `reduce_256` are bignum operations
  (`Uint::<L>::from_be_hex_const`, `Uint::<4>::reduce_once`). The curve25519 and P-256 code
  reach into `ec::` for them.
- `ec/boxed.rs:90-109` `ct_lt` / `reduce_once` on `BoxedUint` are general bignum operations.
- `rsa/registry.rs:159-166` recomputes a DER INTEGER's bit length by hand, and
  `boxed_curve.rs:259-270` `bounded_uint` does the same scan. They belong in `der`
  (`Reader::read_unsigned_integer_bits`), which is also the place to bound widths *before*
  `BoxedUint::from_be_bytes` allocates. `BoxedRsaPublicKey::from_pkcs1_der_with_policy`
  (`rsa/boxed.rs:1682-1686`) allocates the full attacker-length modulus and only then checks
  its size.

### 3.6 [STRUCT] `pub` API that exists only under `cfg(test)`
Shipped public types gain and lose methods depending on the build:
`MlKem768DecapsKey::{generate, from_bytes, from_bytes_validated, to_bytes}`,
`MlKem768EncapsKey::{encapsulate, from_bytes, BYTES}` (`mlkem/mod.rs:105-224`), and
`BoxedRsaPublicKey::{try_new, try_new_with_policy, raw_public, verify_pss_any_salt*}`
(`rsa/boxed.rs:923-1053`). In practice:
- A downstream user who stores an ML-KEM decapsulation key cannot load it back.
- The validated decaps loader is tested but not shipped.
- The checked RSA constructor is tested but not shipped (§1.7).

Either these are API, in which case ship them, or they are test fixtures, in which case they
belong in a `#[cfg(test)] mod fixtures`, not on the public type.

### 3.7 [STRUCT] Test-only bignum algorithms beside production ones
`bignum/mod.rs:15-21` compiles `ct_inverse`, `inverse` and `prime` (483 + 270 + 570 lines)
only for tests. Production uses `safegcd`. If those modules are oracles for safegcd, they
belong in a `bignum/oracle/` test tree, named as oracles. If not, delete them. As it stands,
the module list reads as three inversion algorithms of equal standing.

### 3.8 Smaller items noticed along the way
- **Perf:** `BoxedRsaPrivateKey::public_key()` (`rsa/boxed.rs:1423-1425`) rebuilds a
  `BoxedMontModulus` (R² mod n, quoted at 16-34 µs for 2048-bit) on every call by going
  through `BoxedRsaPublicKey::new`. The private key already holds `n`'s context, or could.
- **Perf:** every ECDSA operation on P-384/P-521 allocates `BoxedUint`s per field-level trait
  call (§3.2).
- **Doc drift:** the `BoxedCurve` docs describe cofactors, subgroup checks and `from_params`
  that do not exist (§1.9). `ec/boxed.rs:16-18` claims `ec` cannot import `x509` (§2.3).
- The doc on `rsa_bits`' "agrees with verify" is not true (§2.1).
- `BoxedEcdsaPrivateKey::generate` and `BoxedEcdhPrivateKey::generate` loop forever on a stuck
  RNG (documented). That is acceptable, but `try_generate` could bound the retries (P(reject)
  < 1/2 per draw, so 128 draws is a 2^-128 false failure) and return `RngError`, which turns
  a hang into a typed failure.
- `BoxedEcdhPrivateKey::diffie_hellman` compares `peer.curve != self.curve`, which is a
  run-time check that the typed `EcKey::P256(..)` split of §3.2 makes a compile-time one.

---

## Suggested order

1. Move the registries out (§3.1) and give them one parsed-key path (§2.2, §2.3). This fixes
   the two live disagreements and the `cert.rs` SPKI looseness.
2. Build the `CurveId` descriptor and delete `BoxedCurve` (§1.9, §2.4).
3. Add `HashId` / `HashAlg` (§1.1), then collapse the PSS API with `PssSpec` (§3.4).
4. Add `CurveArith` with one ECDSA/ECDH, with P-256 as an impl (§3.2, §2.5, §2.9).
5. Collapse the fixed-width RSA keys into views or delete them (§3.3, §2.7).
6. Add the `SharedSecret`, ML-KEM `ParamSet` and CPU-token types (§1.4, §1.5, §1.6).
