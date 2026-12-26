//! Runtime-sized RSA keys.
//!
//! [`BoxedRsaPublicKey`]/[`BoxedRsaPrivateKey`] hold their modulus as a
//! [`BoxedUint`], so they accept keys of a size only known at runtime (e.g.
//! parsed from a certificate).
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use alloc::vec::Vec;

use super::emsa;
use super::private_op::{
    BlindingCache, BoxedRsaCrt, ambient_salt, blinding_seed, derive_crt_boxed,
    raw_private_checked_boxed, salt_from, totient_minus_1,
};
use super::{Error, Pkcs1Digest, RsaPolicy};
use crate::bignum::{BoxedMontModulus, BoxedUint, PublicExponent};
use crate::ct::{ConstantTimeEq, ConstantTimeLess};
use crate::rng::{CryptoRng, RngCore};
use core::sync::atomic::{AtomicU32, Ordering};

/// A runtime-sized RSA public key.
#[derive(Clone, Debug)]
pub struct BoxedRsaPublicKey {
    pub(super) n: BoxedUint,
    pub(super) e: BoxedUint,
    pub(super) mont: BoxedMontModulus,
    /// Modulus length in octets.
    pub(super) k: usize,
}

/// A runtime-sized RSA private key. It always has its factors, which the private
/// operation computes and blinds with: no constructor takes a modulus and
/// exponents alone, and all of them hold the private components to the same
/// checks. Nobody tests the factors for being prime.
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
/// Every private operation uses base blinding. Two-prime keys cache a
/// blinding pair and update it on each use. Fresh pairs and the updates
/// use a key-derived HMAC seed, an operation counter and a salt from the
/// caller's random source or the OS. Signing without a supplied source uses
/// zero salt if OS entropy is unavailable. In that case clones and forked
/// copies can repeat the same sequence. Cloning starts with an empty cache.
///
/// Every result is checked with the public exponent before it is released. If
/// one that was computed with the primes fails, it is computed again without
/// the CRT, and `RsaFault` is reported to diagnostics. Signing returns
/// [`Error::InvalidKey`] if that fails too.
pub struct BoxedRsaPrivateKey {
    /// The public half, `n`, `e`, `k` and the Montgomery context of `n`,
    /// which the private operations work in too. Assembled once, so
    /// [`public_key`](Self::public_key) is a copy.
    pub(super) public: BoxedRsaPublicKey,
    pub(super) d: BoxedUint,
    pub(super) p: BoxedUint,
    pub(super) q: BoxedUint,
    /// The primes beyond `p` and `q` of a multi-prime key (RFC 8017 §3.2
    /// `r_3 ... r_u`, in `otherPrimeInfos` order); empty for a two-prime key.
    pub(super) other_primes: Vec<BoxedUint>,
    /// `∏(rᵢ − 1) − 1`, which is `φ(n) − 1` if the factors are prime.
    pub(super) phi_n_minus_1: BoxedUint,
    /// CRT parameters (`dP`, `dQ`, `qInv`, Fermat exponents, and the
    /// per-extra-prime `(dᵢ, tᵢ)` of a multi-prime key). Boxed so the
    /// extra `BoxedUint`s don't bloat every `AnyPrivateKey`.
    pub(super) crt: alloc::boxed::Box<BoxedRsaCrt>,
    /// HMAC-SHA256 key (derived from `d`) for per-call blinding values.
    pub(super) blinding_seed: [u8; 32],
    /// Per-key operation counter, mixed into every blinder so that repeating a
    /// ciphertext does not repeat the blinded computation. `AtomicU32` (not
    /// `u64`) because some 32-bit targets (e.g. 32-bit PowerPC and MIPS)
    /// have no 64-bit atomics.
    pub(super) blind_counter: AtomicU32,
    /// The cached blinding pair of the two-prime CRT path (see
    /// [`super::private_op`]); empty on construction and on `Clone`.
    pub(super) blind_cache: BlindingCache,
}

// Manual `Clone`: `AtomicU32` is not `Clone`. The clone starts from the
// original's current counter value.
impl Clone for BoxedRsaPrivateKey {
    fn clone(&self) -> Self {
        BoxedRsaPrivateKey {
            public: self.public.clone(),
            d: self.d.clone(),
            p: self.p.clone(),
            q: self.q.clone(),
            other_primes: self.other_primes.clone(),
            phi_n_minus_1: self.phi_n_minus_1.clone(),
            crt: self.crt.clone(),
            blinding_seed: self.blinding_seed,
            blind_counter: AtomicU32::new(self.blind_counter.load(Ordering::Relaxed)),
            // An empty blinding cache: the clone's blinders diverge from
            // the original's through each operation's salt.
            blind_cache: BlindingCache::new(self.public.mont.limbs()),
        }
    }
}

// Show only the public key. Derived Debug would expose the private exponent,
// primes, CRT parameters and blinding seed.
impl core::fmt::Debug for BoxedRsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoxedRsaPrivateKey")
            .field("n", &self.public.n)
            .field("e", &self.public.e)
            .field("k", &self.public.k)
            .finish_non_exhaustive()
    }
}

impl Drop for BoxedRsaPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of every secret-bearing field. `n`, `e`, `mont`,
        // and `k` are public; `d`, `p`, `q`, `phi_n_minus_1`, and the
        // HMAC-SHA256 blinding seed all leak information about the secret
        // key and must be cleared. The volatile stores inside
        // `BoxedUint::zeroize` keep LLVM from eliding the writes.
        self.d.zeroize();
        self.p.zeroize();
        self.q.zeroize();
        for r in &mut self.other_primes {
            r.zeroize();
        }
        self.phi_n_minus_1.zeroize();
        crate::zeroize::Zeroize::zeroize(&mut self.blinding_seed);
    }
}

impl crate::zeroize::ZeroizeOnDrop for BoxedRsaPrivateKey {}

/// Check sizes on the borrowed DER before allocating either bignum.
pub(super) fn check_public_sizes(
    bits: usize,
    exponent_bits: usize,
    policy: &RsaPolicy,
) -> Result<(), Error> {
    if !(policy.min_bits..=policy.max_bits).contains(&bits) {
        return Err(Error::ModulusBits {
            bits,
            policy: *policy,
        });
    }
    if exponent_bits > policy.max_exponent_bits {
        return Err(Error::Exponent);
    }
    Ok(())
}

pub(super) fn validate_public_params(
    n: &BoxedUint,
    e: &BoxedUint,
    policy: &RsaPolicy,
) -> Result<(), Error> {
    check_public_sizes(n.bit_len(), e.bit_len(), policy)?;
    validate_public_exponent(n, e, policy)
}

/// Validates that `(n, e)` form a well-formed RSA public exponent. RFC 8017
/// §3.1 requires `e` coprime to `λ(n)`; without the prime factors we can only
/// enforce the structural shape: `n` odd (hence non-zero), `e ≥ 3`, `e` odd,
/// `e < n`, and `e` within `policy.max_exponent_bits`. These rule out the
/// degenerate values (`0`, `1`, even, oversized) that a malicious SPKI /
/// certificate could otherwise smuggle through and break downstream sign /
/// verify / encrypt math or turn verification into a DoS lever. The `n` odd
/// check is load-bearing: an even (or zero) modulus reaches
/// `BoxedMontModulus::new`, which asserts an odd modulus and would otherwise
/// panic on attacker-controlled input.
fn validate_public_exponent(n: &BoxedUint, e: &BoxedUint, policy: &RsaPolicy) -> Result<(), Error> {
    // A zero modulus is even, so the odd check also rejects `n = 0`.
    if !n.is_odd() {
        return Err(Error::EvenModulus);
    }
    if !public_exponent_shape(e, policy) || !e.lt(n) {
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
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Validates that the parsed PKCS#1 / PKCS#8 private-key components are
/// internally consistent: each prime is odd and at least `5`, the primes are
/// pairwise distinct, and their product is `n` (RFC 8017 §3.2; `primes` is
/// `p`, `q`, then the extra primes of a multi-prime key). Without this check
/// a corrupted (or maliciously crafted) key file with mismatched primes
/// silently slips through and produces wrong signatures, leaks information
/// through the CRT recombination path, and in the worst case enables a
/// Bleichenbacher-style fault on the secret exponent. We reject before the
/// key is constructed.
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
/// What passes here is what `derive_crt_boxed` can work with: distinct odd
/// factors with an exponent `r − 2` that is no degenerate one, hence the floor
/// of 5 (bit length ≥ 3). No real RSA factor is anywhere near that small.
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
            return Err(Error::InvalidKey);
        }
        sum += b;
        if sum > max_sum {
            return Err(Error::InvalidKey);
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
            return Err(Error::InvalidKey);
        }
        // The primes are secret: compare without an early exit at the first
        // differing limb (the branch on the single verdict bit is fine).
        for other in &primes[i + 1..] {
            if r.ct_eq(other).declassify() {
                return Err(Error::InvalidKey);
            }
        }
        prod = prod.mul(r);
    }
    if !prod.ct_eq(n).declassify() {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Validates that the private exponent really inverts `e` in every prime
/// field: `e·(d mod (rᵢ−1)) ≡ 1 (mod rᵢ−1)` for each prime (RFC 8017 §3.2).
/// This is exactly the relation the CRT exponentiations rely on, and a `d`
/// that violates it - a corrupted key file, a fault-injected blob, or a
/// deliberately inconsistent one - otherwise silently produces wrong
/// signatures whose CRT halves can reveal a factor of `n`. Cheap: one
/// reduction and one multiplication per prime, once per parse.
fn validate_crt_consistency(
    e: &BoxedUint,
    d: &BoxedUint,
    primes: &[&BoxedUint],
) -> Result<(), Error> {
    let one = BoxedUint::from_u64(1);
    for prime in primes {
        let pm1 = prime.sub(&one);
        let dx = d.reduce(&pm1);
        if !e.mul(&dx).reduce(&pm1).ct_eq(&one).declassify() {
            return Err(Error::InvalidKey);
        }
    }
    Ok(())
}

pub(super) fn public_exponent_shape(e: &BoxedUint, policy: &RsaPolicy) -> bool {
    e.is_odd() && (2..=policy.max_exponent_bits).contains(&e.bit_len())
}

impl BoxedRsaPublicKey {
    fn from_checked_components(n: BoxedUint, e: BoxedUint) -> Self {
        let k = n.bit_len().div_ceil(8);
        let mont = BoxedMontModulus::new(&n);
        BoxedRsaPublicKey { n, e, mont, k }
    }

    /// [`try_new_with_policy`](Self::try_new_with_policy) under
    /// [`RsaPolicy::DEFAULT`].
    pub fn try_new(n: BoxedUint, e: BoxedUint) -> Result<Self, Error> {
        Self::try_new_with_policy(n, e, &RsaPolicy::DEFAULT)
    }

    /// Builds a public key from modulus `n` and exponent `e`, rejecting a
    /// modulus outside policy, an even modulus or a degenerate exponent.
    pub fn try_new_with_policy(
        n: BoxedUint,
        e: BoxedUint,
        policy: &RsaPolicy,
    ) -> Result<Self, Error> {
        validate_public_params(&n, &e, policy)?;
        Ok(Self::from_checked_components(n, e))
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

    /// Holds the modulus and the exponent to `policy`, as
    /// [`try_new_with_policy`](Self::try_new_with_policy) does, for a key that may have
    /// been read under another.
    pub(crate) fn check_policy(&self, policy: &RsaPolicy) -> Result<(), Error> {
        validate_public_params(&self.n, &self.e, policy)
    }

    /// Whether the modulus is long enough for a PKCS#1 v1.5 signature with `D`. Signing
    /// with a shorter one is [`Error::MessageTooLong`]. Whether that length is safe is
    /// another question.
    pub fn fits_pkcs1v15<D: Pkcs1Digest>(&self) -> bool {
        emsa::pkcs1_fits::<D>(self.k)
    }

    /// Verifies a PKCS#1 v1.5 signature over `msg`, hashing with `D`.
    pub fn verify_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let em = self.recover(sig)?.to_be_bytes(self.k);
        let expected = emsa::pkcs1_encode::<D>(msg, self.k)?;
        if em.ct_eq(&expected).declassify() {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    /// The integer that `sig` was made from: RSAVP1 (RFC 8017 §5.2.2), with the length
    /// check that both schemes begin with. Verification has no other way to the public
    /// operation, so none can leave out a check.
    ///
    /// # Errors
    /// * [`Error::InvalidLength`] if `sig` is not as long as the modulus.
    /// * [`Error::Verification`] if its value is not below the modulus. The Montgomery
    ///   power reduces its base, so without this `s + n` would pass wherever `s` does,
    ///   and anybody could make a second signature out of one.
    pub(super) fn recover(&self, sig: &[u8]) -> Result<BoxedUint, Error> {
        if sig.len() != self.k {
            return Err(Error::InvalidLength);
        }
        let s = BoxedUint::from_be_bytes(sig);
        if !s.ct_lt(&self.n).declassify() {
            return Err(Error::Verification);
        }
        // `e` and `s` are both public, so the public-exponent modexp - sized to
        // `e`'s bit length instead of the modulus width - is the right tool. (For
        // e = 65537 this is ~17 squarings instead of ~2048.)
        Ok(self.mont.pow_public(&s, PublicExponent(&self.e)))
    }
}

impl BoxedRsaPrivateKey {
    /// [`BoxedRsaPublicKey::check_policy`] of the public half. Says nothing about the
    /// private components.
    pub(crate) fn check_public_policy(&self, policy: &RsaPolicy) -> Result<(), Error> {
        self.public.check_policy(policy)
    }

    /// Builds a two-prime private key from all eight RFC 8017 §3.2
    /// `RSAPrivateKey` components - `n`, `e`, `d`, `p`, `q`,
    /// `dP = d mod (p − 1)`, `dQ = d mod (q − 1)` and `qInv = q⁻¹ mod p`
    /// (OpenSSL's `n`, `e`, `d`, `p`, `q`, `dmp1`, `dmq1`, `iqmp`) -
    /// checking the same relations as the PKCS#1 parser under
    /// [`RsaPolicy::LEGACY`] plus the supplied CRT values:
    /// * `n` of 256 to 16384 bits, including legacy sizes;
    /// * `e` odd, `3 ≤ e < n`, `e < 2^256`; `1 ≤ d < n`;
    /// * `p`, `q` odd, `≥ 5`, distinct, and `p · q = n`;
    /// * `e · d ≡ 1 (mod p − 1)` and `(mod q − 1)`, i.e. `d` inverts `e`
    ///   modulo `λ(n) = lcm(p − 1, q − 1)` (a `d` reduced mod `λ(n)` and the
    ///   textbook one mod `φ(n)` are both accepted);
    /// * `dP`, `dQ`, `qInv` equal to `d mod (p − 1)`, `d mod (q − 1)` and
    ///   `q⁻¹ mod p` (fully reduced, so `qInv · q ≡ 1 (mod p)`).
    ///
    /// `p` and `q` are not tested for primality (nor are they by the
    /// parsers): a composite factor breaks the CRT relations, which the
    /// per-operation fault check then catches. The secret comparisons run
    /// on the constant-time limb compare; which check failed is not
    /// reported.
    ///
    /// # Errors
    /// * [`Error::ModulusBits`] for a modulus outside 256..=16384 bits.
    /// * Public key policy errors or [`Error::InvalidKey`] for inconsistent private components.
    #[allow(clippy::too_many_arguments)] // the eight RFC 8017 components
    #[expect(
        clippy::needless_pass_by_value,
        reason = "takes the components as the constructors of the key do"
    )]
    pub fn from_crt_components(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
        dp: BoxedUint,
        dq: BoxedUint,
        qinv: BoxedUint,
    ) -> Result<Self, Error> {
        validate_public_params(&n, &e, &RsaPolicy::LEGACY)?;
        let key = Self::from_factors(n, e, d, p, q, Vec::new())?;
        // The three values were computed anew on the constant-time ladder.
        // One public verdict over the three secret comparisons.
        let crt = &key.crt;
        let ok = crt.dp.ct_eq(&dp) & crt.dq.ct_eq(&dq) & crt.qinv.ct_eq(&qinv);
        if !ok.declassify() {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    /// Every private key is made here: from `n`, `e`, `d`, the first two factors
    /// and those beyond them (RFC 8017 §3.2 `r₃ ... rᵤ`, in `otherPrimeInfos`
    /// order; none for a two-prime key). The private components are checked before
    /// anything is derived from them: the range of `d`, that the factors are odd,
    /// at least 5, distinct and multiply to `n`, and that `d` inverts `e` modulo
    /// each of them less one. Failing that is [`Error::InvalidKey`]. So every key
    /// has CRT parameters and what the blinding needs.
    ///
    /// The size and shape of `n` and `e` are for the caller to check, under its
    /// own policy.
    pub(super) fn from_factors(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
        other_primes: Vec<BoxedUint>,
    ) -> Result<Self, Error> {
        let (phi_n_minus_1, crt) = {
            let mut factors: Vec<&BoxedUint> = alloc::vec![&p, &q];
            factors.extend(other_primes.iter());
            validate_private_exponent(&n, &d)?;
            validate_private_components(&n, &factors)?;
            validate_crt_consistency(&e, &d, &factors)?;
            (
                totient_minus_1(&factors),
                derive_crt_boxed(&p, &q, &other_primes, &d),
            )
        };
        let public = BoxedRsaPublicKey::from_checked_components(n, e);
        let blind_cache = BlindingCache::new(public.mont.limbs());
        Ok(BoxedRsaPrivateKey {
            blinding_seed: blinding_seed(&d),
            public,
            d,
            p,
            q,
            other_primes,
            phi_n_minus_1,
            crt,
            blind_counter: AtomicU32::new(0),
            blind_cache,
        })
    }

    /// The public half. It has had the checks of the constructor that built this
    /// key, no more.
    pub fn public_key(&self) -> &BoxedRsaPublicKey {
        &self.public
    }

    /// The modulus.
    pub fn modulus(&self) -> &BoxedUint {
        &self.public.n
    }

    /// The private exponent `d`.
    pub fn private_exponent(&self) -> &BoxedUint {
        &self.d
    }

    /// The public exponent.
    pub fn exponent(&self) -> &BoxedUint {
        &self.public.e
    }

    /// Number of factors, at least two.
    pub fn num_primes(&self) -> usize {
        2 + self.other_primes.len()
    }

    /// The first two factors `(p, q)`.
    /// When [`Self::num_primes`] exceeds two, this pair alone cannot reconstruct the key.
    pub fn primes(&self) -> (&BoxedUint, &BoxedUint) {
        (&self.p, &self.q)
    }

    /// Signs `msg` with PKCS#1 v1.5, hashing with `D`. The private
    /// operation's blinding salt comes from the OS, or is zero where there
    /// is none; [`sign_pkcs1v15_with_rng`](Self::sign_pkcs1v15_with_rng)
    /// takes it from the caller's source instead.
    pub fn sign_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let em = emsa::pkcs1_encode::<D>(msg, self.public.k)?;
        self.sign_encoded(em, &ambient_salt())
    }

    /// [`sign_pkcs1v15`](Self::sign_pkcs1v15) with the blinding salt drawn
    /// from `rng`. The signature is the same; a failing source is
    /// [`Error::Entropy`]. It is not asked if the modulus is too short.
    pub fn sign_pkcs1v15_with_rng<D: Pkcs1Digest, R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let em = emsa::pkcs1_encode::<D>(msg, self.public.k)?;
        let salt = salt_from(rng).map_err(Error::Entropy)?;
        self.sign_encoded(em, &salt)
    }

    /// The signature over an encoded message: RSASP1 (RFC 8017 §5.2.1), as long as the
    /// modulus. `em` may be shorter than that, as PSS can make it. Its value has to be
    /// below the modulus, which the leading zeros of both encodings see to. `salt`
    /// blinds this operation (see `rsa::private_op`).
    pub(super) fn sign_encoded(&self, mut em: Vec<u8>, salt: &[u8; 16]) -> Result<Vec<u8>, Error> {
        let m = BoxedUint::from_be_bytes(&em);
        let s = raw_private_checked_boxed(self, &m, salt)?;
        em.resize(self.public.k, 0);
        s.write_be_bytes(&mut em);
        crate::ct::declassify_mut(em.as_mut_slice());
        Ok(em)
    }
}

#[cfg(test)]
#[path = "tests/boxed.rs"]
mod tests;
