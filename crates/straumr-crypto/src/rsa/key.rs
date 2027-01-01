//! Runtime-sized RSA keys.
//!
//! [`RsaPublicKey`]/[`RsaPrivateKey`] hold their modulus as a
//! [`BoxedUint`], so they accept keys of a size only known at runtime (e.g.
//! parsed from a certificate).
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use alloc::vec::Vec;

use super::private_op::{Blinding, RsaCrt, derive_crt, raw_private_checked, salt_from};
use super::work::{MAX_EXPONENT_BITS, check_prime_count};
use super::{Error, ModulusSizes};
use crate::bignum::{BoxedMontModulus, BoxedUint, PublicExponent, SecretInt};
use crate::ct::{ConstantTimeEq, ConstantTimeLess};
use crate::rng::CryptoRng;

/// Ordered factors supplied by an importer. No primality is implied.
pub struct Factors {
    pub p: SecretInt,
    pub q: SecretInt,
    pub others: Vec<SecretInt>,
}
/// The non-redundant fields of an RFC 8017 private key.
pub struct PrivateComponents {
    pub n: BoxedUint,
    pub e: BoxedUint,
    pub d: SecretInt,
    pub factors: Factors,
}
/// Redundant fields for one factor after the first two.
pub struct ExtraCrt {
    pub exponent: SecretInt,
    pub coefficient: SecretInt,
}
/// Supplied exponents and coefficients, checked against the factors in order.
pub struct SuppliedCrt {
    pub dp: SecretInt,
    pub dq: SecretInt,
    pub qinv: SecretInt,
    pub others: Vec<ExtraCrt>,
}
pub(super) enum CrtInput {
    Generated,
    Check(SuppliedCrt),
    OpenSsh(SecretInt),
}

/// The two numbers of a public key that have had their checks, and the size that was found.
pub(super) struct CheckedPublicParts {
    bits: u32,
    n: BoxedUint,
    e: BoxedUint,
}
impl CheckedPublicParts {
    pub(super) fn new(n: BoxedUint, e: BoxedUint, sizes: ModulusSizes) -> Result<Self, Error> {
        let bits = validate_public_params(&n, &e, sizes)?;
        Ok(Self { bits, n, e })
    }
}

/// A runtime-sized RSA public key.
#[derive(Clone, Debug)]
pub struct RsaPublicKey {
    n: BoxedUint,
    e: BoxedUint,
    pub(super) mont: BoxedMontModulus,
    bits: u32,
    /// Modulus length in octets.
    pub(super) k: usize,
}

// Montgomery precomputation and widths are derived from the modulus.
impl PartialEq for RsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.n == other.n && self.e == other.e
    }
}
impl Eq for RsaPublicKey {}

/// A runtime-sized RSA private key. It always has its factors, which the private
/// operation computes with: no constructor takes a modulus and
/// exponents alone, and all of them hold the private components to the same
/// checks. The factors of a key that is read are not tested for being prime. Those of
/// [`try_generate`](Self::try_generate) are.
///
/// # Multi-prime keys
///
/// RFC 8017 §3.2 multi-prime keys (`RSAPrivateKey` `version = 1` with
/// `otherPrimeInfos`, `n = p · q · r₃ ⋯ rᵤ`) are accepted by the PKCS#1 /
/// PKCS#8 parsers.
/// The extra primes are kept, the private operation runs the `u`-prime CRT
/// (RFC 8017 §5.1.2 step 2.b, Garner) under the same blinding and fault
/// check as the two-prime path, and the key re-serializes as `version = 1`.
/// Generating multi-prime keys is not supported. The public key is `(n, e)`
/// as always.
///
/// # Side-channel protection
///
/// Every private operation uses base blinding. A key caches a
/// blinding pair and updates it on each use. Fresh pairs and the updates
/// use a key-derived HMAC seed, an operation counter and a salt from the
/// caller's random source, or from the system's where a function takes none.
/// So every signature needs randomness when it is made, also one that comes
/// out the same each time, and a source that fails is [`crate::rsa::SignError::Entropy`]. That
/// the key could be read says nothing about that, for a program that gives up
/// access to the system in between. Cloning starts with an empty cache.
///
/// Every result is checked with the public exponent before it is released. If
/// one that was computed with the primes fails, it is computed again without
/// the CRT, and `RsaFault` is reported to diagnostics. Signing returns
/// [`crate::rsa::SignError::SelfCheck`] if that result fails its check too.
#[derive(Clone)]
pub struct RsaPrivateKey {
    pub(super) blinding: Blinding,
    /// The public half, `n`, `e`, `k` and the Montgomery context of `n`,
    /// which the private operations work in too.
    pub(super) public: RsaPublicKey,
    pub(super) d: SecretInt,
    /// CRT parameters (`dP`, `dQ`, `qInv`, and the
    /// per-extra-prime `(dᵢ, tᵢ)` of a multi-prime key). In a `Box` so the
    /// extra `BoxedUint`s don't bloat every `AnyPrivateKey`.
    pub(super) crt: alloc::boxed::Box<RsaCrt>,
}

// Show only the public key. Derived Debug would expose the private exponent,
// primes, CRT parameters and blinding seed.
impl core::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("n", self.public.modulus())
            .field("e", self.public.exponent())
            .field("k", &self.public.k)
            .finish_non_exhaustive()
    }
}

// Each field with a secret in it wipes itself.
impl straumr_base::wipe::ZeroizeOnDrop for RsaPrivateKey {}

/// Check sizes on the borrowed DER before allocating either bignum. Gives the size of the
/// modulus, which is among `sizes`.
pub(super) fn check_public_sizes(
    bits: usize,
    exponent_bits: usize,
    sizes: ModulusSizes,
) -> Result<u32, Error> {
    let Some(size) = u32::try_from(bits)
        .ok()
        .filter(|&bits| sizes.contains(bits))
    else {
        return Err(Error::ModulusBits {
            bits,
            allowed: sizes,
        });
    };
    if exponent_bits > MAX_EXPONENT_BITS {
        return Err(Error::ExponentBits {
            bits: exponent_bits,
            max: MAX_EXPONENT_BITS,
        });
    }
    Ok(size)
}

fn validate_public_params(n: &BoxedUint, e: &BoxedUint, sizes: ModulusSizes) -> Result<u32, Error> {
    let bits = check_public_sizes(n.bit_len(), e.bit_len(), sizes)?;
    validate_public_exponent(n, e)?;
    Ok(bits)
}

/// Validates that `(n, e)` form a well-formed RSA public exponent. RFC 8017
/// §3.1 requires `e` coprime to `λ(n)`; without the prime factors we can only
/// enforce the structural shape: `n` odd (hence non-zero), `e ≥ 3`, `e` odd,
/// and `e < n`. The caller checks both sizes first. Together these checks rule out the
/// degenerate values (`0`, `1`, even, oversized) that a malicious SPKI /
/// certificate could otherwise smuggle through and break downstream sign /
/// verify / encrypt math or turn verification into a DoS lever. The `n` odd
/// check is load-bearing: an even (or zero) modulus reaches
/// `BoxedMontModulus::new`, which asserts an odd modulus and would otherwise
/// panic on attacker-controlled input.
fn validate_public_exponent(n: &BoxedUint, e: &BoxedUint) -> Result<(), Error> {
    // A zero modulus is even, so the odd check also rejects `n = 0`.
    if !n.is_odd() {
        return Err(Error::EvenModulus);
    }
    if !public_exponent_shape(e) || !e.lt(n) {
        return Err(Error::Exponent);
    }
    Ok(())
}

/// Validates the private exponent's range: `1 ≤ d < n`. `d = 0` turns every
/// private operation into the constant `1`; `d ≥ n` is never what a
/// well-formed PKCS#1 blob carries (RFC 8017 §3.2 defines `d` as a positive
/// integer below `n`), and an oversized `d` widens the constant-time
/// exponentiation past the modulus width - leaking, via timing, that the key
/// is malformed and costing proportionally more per operation.
fn validate_private_exponent(n: &BoxedUint, d: &BoxedUint) -> Result<(), Error> {
    if (d.ct_is_zero() | !d.ct_lt(n)).declassify() {
        return Err(Error::InvalidKey(super::KeyFault::PrivateExponent));
    }
    Ok(())
}

/// Validates that the parsed PKCS#1 / PKCS#8 private-key components are
/// internally consistent: each prime is odd and at least `5`, the primes are
/// pairwise distinct, and their product is `n` (RFC 8017 §3.2; `primes` is
/// `p`, `q`, then the extra primes of a multi-prime key).
///
/// Of a key that is refused this shows which check it failed, and of any key the sizes
/// of its primes. Nothing else about them steers a branch.
///
/// The primes are size-checked *before* anything is multiplied: no prime may
/// be wider than `n`, and the bit lengths must sum to at most
/// `bits(n) + (#primes − 1)` (a product of factors of `b₁ ... b_k` bits has at
/// least `Σbᵢ − (k − 1)` bits, so a larger sum can never equal `n`). Without
/// this, an attacker-supplied blob with megabyte-sized "primes" drove the
/// schoolbook product quadratically (a 2 MB key file cost ~12 s of CPU)
/// before the final comparison rejected it.
///
/// What passes here is what `derive_crt` can work with: distinct odd
/// factors of at least 5 (bit length ≥ 3). Whether two have a divisor in common is not
/// seen here. `derive_crt` finds that out and refuses the key.
/// No real RSA factor is anywhere near that small.
pub(super) fn validate_private_components(
    n: &BoxedUint,
    primes: &[&BoxedUint],
) -> Result<(), Error> {
    let n_bits = n.bit_len();
    let max_sum = n_bits + primes.len().saturating_sub(1);
    let mut sum = 0usize;
    for r in primes {
        let b = r.public_bit_len();
        // With the odd check below, 3 bits are `r ≥ 5`: this refuses 0, 1 and 3.
        if b < 3 || b > n_bits {
            return Err(Error::InvalidKey(super::KeyFault::FactorSize));
        }
        sum += b;
        if sum > max_sum {
            return Err(Error::InvalidKey(super::KeyFault::FactorWidths));
        }
    }
    let one = BoxedUint::from_u64(1);
    let mut prod = one.clone();
    for (i, r) in primes.iter().enumerate() {
        // An even prime is invalid for RSA (the only even prime is 2, far
        // below the size of any legitimate factor). Reject even primes
        // explicitly: an even factor cannot be a real prime and never reaches
        // the assert-odd Montgomery path that an even `n` would.
        if !crate::ct::declassify(r.is_odd()) {
            return Err(Error::InvalidKey(super::KeyFault::EvenFactor));
        }
        // The primes are secret: compare without an early exit at the first
        // differing limb (the branch on the single verdict bit is fine).
        for other in &primes[i + 1..] {
            if r.ct_eq(other).declassify() {
                return Err(Error::InvalidKey(super::KeyFault::RepeatedFactor));
            }
        }
        prod = prod.mul(r);
    }
    if !prod.ct_eq(n).declassify() {
        return Err(Error::InvalidKey(super::KeyFault::Product));
    }
    Ok(())
}

/// The CRT exponents `dᵢ = d mod (rᵢ−1)`, one for each prime, once it is known that
/// the private exponent really inverts `e` in every prime field:
/// `e·dᵢ ≡ 1 (mod rᵢ−1)` (RFC 8017 §3.2).
/// This is exactly the relation the CRT exponentiations rely on. With a `d`
/// that violates it - of a corrupted key file, a fault-injected blob, or a
/// deliberately inconsistent one - they give wrong results that can reveal a
/// factor of `n`, and only the check of each result would hold them back. Reducing `d` is a
/// division of its whole width bit by bit, so what was checked is handed on and
/// not computed again.
pub(super) fn crt_exponent(
    e: &BoxedUint,
    d: &BoxedUint,
    factor: &BoxedUint,
) -> Result<BoxedUint, Error> {
    let one = BoxedUint::from_u64(1);
    let pm1 = factor.sub(&one);
    let dx = d.reduce(&pm1);
    if e.mul(&dx).reduce(&pm1).ct_eq(&one).declassify() {
        Ok(dx)
    } else {
        Err(Error::InvalidKey(super::KeyFault::Inverse))
    }
}

pub(super) fn public_exponent_shape(e: &BoxedUint) -> bool {
    e.is_odd() && e.bit_len() >= 2
}

impl RsaPublicKey {
    fn from_checked_components(parts: CheckedPublicParts) -> Self {
        let mont = BoxedMontModulus::new(&parts.n);
        RsaPublicKey {
            n: parts.n,
            e: parts.e,
            mont,
            bits: parts.bits,
            k: parts.bits.div_ceil(8) as usize,
        }
    }

    /// [`try_new_with_sizes`](Self::try_new_with_sizes) with
    /// [`ModulusSizes::DEFAULT`].
    pub fn try_new(n: BoxedUint, e: BoxedUint) -> Result<Self, Error> {
        Self::try_new_with_sizes(n, e, ModulusSizes::DEFAULT)
    }

    /// Builds a public key from modulus `n` and exponent `e`, rejecting a
    /// modulus that is not among `sizes` or is even, and a degenerate exponent or one of more
    /// than 256 bits.
    pub fn try_new_with_sizes(
        n: BoxedUint,
        e: BoxedUint,
        sizes: ModulusSizes,
    ) -> Result<Self, Error> {
        Ok(Self::from_checked_components(CheckedPublicParts::new(
            n, e, sizes,
        )?))
    }

    /// The size of the modulus in bits.
    pub fn modulus_bits(&self) -> u32 {
        self.bits
    }

    /// The modulus `n`.
    pub fn modulus(&self) -> &BoxedUint {
        &self.n
    }

    /// The public exponent `e`. Downstream protocols (SSH `ssh-rsa` key
    /// blobs, JWK `RSAPublicKey`) need to re-emit `(n, e)` byte-for-byte
    /// from a parsed key.
    pub fn exponent(&self) -> &BoxedUint {
        &self.e
    }

    /// All that [`try_new_with_sizes`](Self::try_new_with_sizes) checks, for a key that may
    /// have been read with other sizes.
    pub(crate) fn check(&self, sizes: ModulusSizes) -> Result<(), Error> {
        validate_public_params(&self.n, &self.e, sizes).map(drop)
    }

    /// The integer that `sig` was made from: RSAVP1 (RFC 8017 §5.2.2), with the length
    /// check that both schemes begin with. Verification has no other way to the public
    /// operation, so none can leave out a check.
    ///
    /// # Errors
    /// * [`crate::rsa::VerifyError::InvalidLength`] if `sig` is not as long as the modulus.
    /// * [`crate::rsa::VerifyError::Verification`] if its value is not below the modulus. The Montgomery
    ///   power reduces its base, so without this `s + n` would pass wherever `s` does,
    ///   and anybody could make a second signature out of one.
    // That is why an RSA signature has no type of its own, unlike one of ECDSA or ML-DSA. All
    // that could be checked as it is read are these two, and both need the key. They are
    // here, where nobody gets past them, and a type would only repeat them.
    pub(super) fn recover(&self, sig: &[u8]) -> Result<BoxedUint, super::VerifyError> {
        if sig.len() != self.k {
            return Err(crate::rsa::VerifyError::InvalidLength);
        }
        let s = BoxedUint::from_be_bytes(sig);
        if !s.ct_lt(&self.n).declassify() {
            return Err(crate::rsa::VerifyError::Verification);
        }
        // `e` and `s` are both public, so the public-exponent modexp - sized to
        // `e`'s bit length instead of the modulus width - is the right tool. (For
        // e = 65537 this is ~17 squarings instead of ~2048.)
        Ok(self.mont.pow_public(&s, PublicExponent(&self.e)))
    }
}

impl RsaPrivateKey {
    /// Checks the size of the modulus and all supplied CRT values in RFC 8017 order.
    /// There may be eight factors at most.
    /// The factors must be odd, distinct, pairwise coprime and at least five.
    /// Their product must equal n and d must invert e modulo each factor minus one.
    /// These checks do not establish primality.
    pub fn from_crt_components(
        parts: PrivateComponents,
        crt: SuppliedCrt,
        sizes: ModulusSizes,
    ) -> Result<Self, Error> {
        let PrivateComponents { n, e, d, factors } = parts;
        let public = CheckedPublicParts::new(n, e, sizes)?;
        Self::assemble(public, d, factors, CrtInput::Check(crt))
    }

    /// OpenSSH supplies only q⁻¹ mod p of the CRT fields. Derive both
    /// exponents and check that coefficient under the same validation
    /// rules as [Self::from_crt_components]. Exactly two factors are allowed.
    pub fn from_openssh_components(
        parts: PrivateComponents,
        iqmp: SecretInt,
        sizes: ModulusSizes,
    ) -> Result<Self, Error> {
        let PrivateComponents { n, e, d, factors } = parts;
        if !factors.others.is_empty() {
            return Err(Error::InvalidKey(super::KeyFault::CrtMismatch));
        }
        Self::assemble(
            CheckedPublicParts::new(n, e, sizes)?,
            d,
            factors,
            CrtInput::OpenSsh(iqmp),
        )
    }

    // Tiny moduli and e = 1 are useful only to exercise the arithmetic.
    #[cfg(test)]
    pub(super) fn test_key(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
        others: Vec<BoxedUint>,
    ) -> Result<Self, Error> {
        Self::assemble(
            CheckedPublicParts {
                bits: n.bit_len() as u32,
                n,
                e,
            },
            d.into_secret(),
            Factors {
                p: p.into_secret(),
                q: q.into_secret(),
                others: others.into_iter().map(BoxedUint::into_secret).collect(),
            },
            CrtInput::Generated,
        )
    }

    /// Every private key is made here: from `n`, `e`, `d`, the first two factors
    /// and those beyond them (RFC 8017 §3.2 `r₃ ... rᵤ`, in `otherPrimeInfos`
    /// order; none for a two-prime key). There is no key unless the private components
    /// pass their checks: the range of `d`, that the factors are odd,
    /// at least 5, distinct and multiply to `n`, that `d` inverts `e` modulo
    /// each of them less one, and that no two have a divisor in common. Failing that, it
    /// is an error. So every key
    /// has CRT parameters and what the blinding needs.
    pub(super) fn assemble(
        parts: CheckedPublicParts,
        d: SecretInt,
        factors: Factors,
        input: CrtInput,
    ) -> Result<Self, Error> {
        check_prime_count(2 + factors.others.len())?;
        let mut all = alloc::vec![factors.p.arithmetic(), factors.q.arithmetic()];
        all.extend(factors.others.iter().map(SecretInt::arithmetic));
        validate_private_exponent(&parts.n, d.arithmetic())?;
        validate_private_components(&parts.n, &all)?;
        let crt = derive_crt(factors, &parts.e, &d)?;
        match input {
            CrtInput::Generated => {}
            CrtInput::OpenSsh(iqmp) => {
                if !crt.qinv.integer().ct_eq(iqmp.arithmetic()).declassify() {
                    return Err(Error::InvalidKey(super::KeyFault::CrtMismatch));
                }
            }
            CrtInput::Check(s) => {
                if s.others.len() != crt.others.len() {
                    return Err(Error::InvalidKey(super::KeyFault::CrtMismatch));
                }
                let mut ok = crt.p.power.exponent().ct_eq(&s.dp)
                    & crt.q.power.exponent().ct_eq(&s.dq)
                    & crt.qinv.integer().ct_eq(s.qinv.arithmetic());
                for (a, b) in crt.others.iter().zip(&s.others) {
                    ok &= a.factor.power.exponent().ct_eq(&b.exponent)
                        & a.t.integer().ct_eq(b.coefficient.arithmetic());
                }
                if !ok.declassify() {
                    return Err(Error::InvalidKey(super::KeyFault::CrtMismatch));
                }
            }
        }
        let public = RsaPublicKey::from_checked_components(parts);
        Ok(RsaPrivateKey {
            blinding: Blinding::new(&d),
            public,
            d,
            crt,
        })
    }

    /// The public half. It has had the checks of the constructor that built this
    /// key, no more.
    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    /// The modulus.
    pub fn modulus(&self) -> &BoxedUint {
        self.public.modulus()
    }

    /// The private exponent, exportable only into a guarded buffer.
    pub fn private_exponent(&self) -> &SecretInt {
        &self.d
    }

    /// The public exponent.
    pub fn exponent(&self) -> &BoxedUint {
        self.public.exponent()
    }

    /// Number of factors, at least two.
    pub fn factor_count(&self) -> usize {
        2 + self.crt.others.len()
    }
    /// All secret factors in RFC 8017 order.
    pub fn factors(&self) -> impl Iterator<Item = &SecretInt> {
        let (p, q) = self.first_pair();
        [p, q]
            .into_iter()
            .chain(self.crt.others.iter().map(|o| &o.factor.value))
    }
    /// The two factors with the special coefficient q⁻¹ mod p.
    pub fn first_pair(&self) -> (&SecretInt, &SecretInt) {
        (&self.crt.p.value, &self.crt.q.value)
    }

    /// The signature over an encoded message: RSASP1 (RFC 8017 §5.2.1), as long as the
    /// modulus. `em` may be shorter than that, as PSS can make it. Its value has to be
    /// below the modulus, which the leading zeros of both encodings see to. `rng`
    /// gives the salt that blinds this operation (see `rsa::private_op`). It is drawn
    /// here, so that no way to a signature can do without or name one.
    pub(super) fn sign_encoded(
        &self,
        em: Vec<u8>,
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>, super::SignError> {
        let salt = salt_from(rng).map_err(crate::rsa::SignError::Entropy)?;
        let m = BoxedUint::from_be_bytes(&em);
        let s = raw_private_checked(self, &m, &salt)?;
        s.signature(em, self.public.k)
    }
}
