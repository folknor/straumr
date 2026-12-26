//! Runtime-sized RSA keys.
//!
//! [`BoxedRsaPublicKey`]/[`BoxedRsaPrivateKey`] hold their modulus as a
//! [`BoxedUint`], so they accept keys of a size only known at runtime (e.g.
//! parsed from a certificate).
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use alloc::vec;
use alloc::vec::Vec;

use super::emsa::{self, RawPrivate, RawPublic};
use super::private_op::{
    BlindingCache, BoxedRsaCrt, derive_blinding_boxed, derive_crt_boxed, raw_private_checked_boxed,
};
use super::{Error, Pkcs1Digest, RsaPolicy};
use crate::bignum::{BoxedMontModulus, BoxedUint, PublicExponent};
use crate::ct::ConstantTimeEq;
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

/// A runtime-sized RSA private key (signing uses `c^d mod n`; the prime factors
/// `p`, `q` are kept when the key was generated here, enabling PKCS#1 export
/// with CRT parameters, and are zero for keys imported without them).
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
/// Keys with prime factors use base blinding. Two-prime keys cache a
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
    /// `φ(n) − 1 = ∏(rᵢ − 1) − 1` when the primes are known; `None` when
    /// the key was imported without them (then blinding is disabled).
    pub(super) phi_n_minus_1: Option<BoxedUint>,
    /// CRT parameters (`dP`, `dQ`, `qInv`, Fermat exponents, and the
    /// per-extra-prime `(dᵢ, tᵢ)` of a multi-prime key) when the primes are
    /// known and usable; `None` disables the CRT fast path. Boxed so the
    /// extra `BoxedUint`s don't bloat every `AnyPrivateKey`.
    pub(super) crt: Option<alloc::boxed::Box<BoxedRsaCrt>>,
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
        if let Some(phi) = self.phi_n_minus_1.as_mut() {
            phi.zeroize();
        }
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
pub(super) fn validate_private_exponent(n: &BoxedUint, d: &BoxedUint) -> Result<(), Error> {
    if d.is_zero() || !d.lt(n) {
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
/// The primes are size-checked *before* anything is multiplied: no prime may
/// be wider than `n`, and the bit lengths must sum to at most
/// `bits(n) + (#primes − 1)` (a product of factors of `b₁ ... b_k` bits has at
/// least `Σbᵢ − (k − 1)` bits, so a larger sum can never equal `n`). Without
/// this, an attacker-supplied blob with megabyte-sized "primes" drove the
/// schoolbook product quadratically (a 2 MB key file cost ~12 s of CPU)
/// before the final comparison rejected it.
///
/// The `≥ 5` floor (bit length ≥ 3) matches what `derive_crt_boxed` needs:
/// a prime of `3` is accepted by nothing else on the CRT path, so a key
/// carrying one used to import with no CRT parameters and re-export with
/// `qInv = 0`. No real RSA factor is anywhere near that small.
pub(super) fn validate_private_components(
    n: &BoxedUint,
    primes: &[&BoxedUint],
) -> Result<(), Error> {
    let n_bits = n.bit_len();
    let max_sum = n_bits + primes.len().saturating_sub(1);
    let mut sum = 0usize;
    for r in primes {
        let b = r.bit_len();
        if b > n_bits {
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
        // `r ≥ 4` (with the odd check below, `r ≥ 5`): rejects 0, 1 and the
        // CRT-unusable `3`. The bit length is already public above.
        if r.bit_len() < 3 {
            return Err(Error::InvalidKey);
        }
        // An even prime is invalid for RSA (the only even prime is 2, far
        // below the size of any legitimate factor). Reject even primes
        // explicitly: an even factor cannot be a real prime and never reaches
        // the assert-odd Montgomery path that an even `n` would.
        if !r.is_odd() {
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
pub(super) fn validate_crt_consistency(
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
    pub(crate) fn fits_pkcs1v15<D: Pkcs1Digest>(&self) -> bool {
        emsa::pkcs1_fits::<D>(self.k)
    }

    /// Verifies a PKCS#1 v1.5 signature over `msg`, hashing with `D`.
    pub fn verify_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (mut em, mut expected) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pkcs1v15::<D, _>(self, msg, sig, &mut em, &mut expected)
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
        validate_private_exponent(&n, &d)?;
        validate_private_components(&n, &[&p, &q])?;
        validate_crt_consistency(&e, &d, &[&p, &q])?;
        let key = Self::from_components_with_primes(n, e, d, p, q);
        // `derive_crt_boxed` recomputed the three values on the
        // constant-time ladder. Of the primes the checks above let through
        // it declines none (`validate_private_components` already enforces
        // its 3-bit floor); the `else` arm is defensive.
        let Some(crt) = key.crt.as_deref() else {
            return Err(Error::InvalidKey);
        };
        // One public verdict over the three secret comparisons.
        let ok = crt.dp.ct_eq(&dp) & crt.dq.ct_eq(&dq) & crt.qinv.ct_eq(&qinv);
        if !ok.declassify() {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    /// Builds a private key from `n`, `e`, and the private exponent `d` (without
    /// the prime factors, so CRT-based PKCS#1 export and base-blinding are
    /// unavailable; see the struct docs).
    ///
    /// This constructor performs **no validation** - it is intended for
    /// components that are already trusted. Untrusted input (key files,
    /// PKCS#1/PKCS#8 blobs) must go through the fallible parsers -
    /// [`Self::from_pkcs1_der`] / [`Self::from_pkcs8_der`] - which validate
    /// the components first.
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires
    /// an odd modulus).
    #[cfg(any(test, straumr_probe))]
    pub(crate) fn from_components(n: BoxedUint, e: BoxedUint, d: BoxedUint) -> Self {
        let public = BoxedRsaPublicKey::from_checked_components(n, e);
        let blind_cache = BlindingCache::new(public.mont.limbs());
        let p = BoxedUint::zero(1);
        let q = BoxedUint::zero(1);
        let (phi_n_minus_1, blinding_seed) = derive_blinding_boxed(&[&p, &q], &d);
        BoxedRsaPrivateKey {
            public,
            d,
            p,
            q,
            other_primes: Vec::new(),
            phi_n_minus_1,
            crt: None,
            blinding_seed,
            blind_counter: AtomicU32::new(0),
            blind_cache,
        }
    }

    /// Builds a private key from `n`, `e`, `d` **and** the prime factors
    /// `p`/`q`, so base-blinding stays enabled (unlike
    /// [`from_components`](Self::from_components), which drops the primes and
    /// thus the blinding).
    ///
    /// Like the other component constructors this performs **no validation**;
    /// the components must already be a consistent, trusted key.
    /// Use the validating PKCS#1 or PKCS#8 parsers for key files.
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires an
    /// odd modulus).
    pub(super) fn from_components_with_primes(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
    ) -> Self {
        Self::from_components_with_other_primes(n, e, d, p, q, Vec::new())
    }

    /// Builds a multi-prime private key (RFC 8017 §3.2) from `n`, `e`, `d`,
    /// the first two primes `p`/`q` and the extra primes `r₃ ... rᵤ`
    /// (`other_primes`, in `otherPrimeInfos` order, so that
    /// `n = p · q · r₃ ⋯ rᵤ`). The CRT exponents and coefficients
    /// (`dP`, `dQ`, `qInv`, `dᵢ`, `tᵢ`) are derived here on the
    /// constant-time ladder; the private operation runs the `u`-prime CRT
    /// with the same blinding and fault check as the two-prime path. An
    /// empty `other_primes` is exactly
    /// [`from_components_with_primes`](Self::from_components_with_primes).
    ///
    /// Like the other component constructors this performs **no validation**;
    /// the components must already be a consistent, trusted key (untrusted
    /// blobs go through [`from_pkcs1_der`](Self::from_pkcs1_der) /
    /// [`from_pkcs8_der`](Self::from_pkcs8_der), which check the primes
    /// against `n` and `d` against `e` in every prime field). Degenerate
    /// primes (even, below 3 bits, or repeated) disable the CRT fast path
    /// rather than panic. A key whose primes do not actually factor `n`
    /// cannot sign: they also undo the blinding, so the check of the result
    /// fails and signing returns [`Error::InvalidKey`].
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires an
    /// odd modulus).
    pub(super) fn from_components_with_other_primes(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
        other_primes: Vec<BoxedUint>,
    ) -> Self {
        let public = BoxedRsaPublicKey::from_checked_components(n, e);
        let blind_cache = BlindingCache::new(public.mont.limbs());
        let (phi_n_minus_1, blinding_seed) = {
            let mut all: Vec<&BoxedUint> = alloc::vec![&p, &q];
            all.extend(other_primes.iter());
            derive_blinding_boxed(&all, &d)
        };
        let crt = derive_crt_boxed(&p, &q, &other_primes, &d);
        BoxedRsaPrivateKey {
            public,
            d,
            p,
            q,
            other_primes,
            phi_n_minus_1,
            crt,
            blinding_seed,
            blind_counter: AtomicU32::new(0),
            blind_cache,
        }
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

    /// Number of stored factors, zero for a key imported without factors.
    pub fn num_primes(&self) -> usize {
        self.primes().map_or(0, |_| 2 + self.other_primes.len())
    }

    /// The first two prime factors `(p, q)` when retained.
    /// When [`Self::num_primes`] exceeds two, this pair alone cannot reconstruct the key.
    pub fn primes(&self) -> Option<(&BoxedUint, &BoxedUint)> {
        if self.p.is_zero() || self.q.is_zero() {
            None
        } else {
            Some((&self.p, &self.q))
        }
    }

    /// Signs `msg` with PKCS#1 v1.5, hashing with `D`. The private
    /// operation's blinding salt comes from the OS, or is zero where there
    /// is none; [`sign_pkcs1v15_with_rng`](Self::sign_pkcs1v15_with_rng)
    /// takes it from the caller's source instead.
    pub fn sign_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.public.k];
        let salt = crate::rsa::private_op::ambient_salt();
        emsa::sign_pkcs1v15::<D, _>(self, msg, &salt, &mut out)?;
        Ok(out)
    }

    /// [`sign_pkcs1v15`](Self::sign_pkcs1v15) with the blinding salt drawn
    /// from `rng`. The signature is the same; a failing source is
    /// [`Error::Entropy`].
    pub fn sign_pkcs1v15_with_rng<D: Pkcs1Digest, R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.public.k];
        let salt = crate::rsa::private_op::salt_from(rng).map_err(Error::Entropy)?;
        emsa::sign_pkcs1v15::<D, _>(self, msg, &salt, &mut out)?;
        Ok(out)
    }
}

/// A private key of the modulus and exponent of `public` with a private exponent
/// that is not theirs, and without primes. No parser makes a key without
/// primes, and the private operation takes another way with one.
#[cfg(straumr_probe)]
pub fn rsa_key_without_primes(public: &BoxedRsaPublicKey) -> BoxedRsaPrivateKey {
    BoxedRsaPrivateKey::from_components(
        public.n.clone(),
        public.e.clone(),
        BoxedUint::from_u64(12345),
    )
}

impl RawPublic for BoxedRsaPublicKey {
    fn key_size(&self) -> usize {
        self.k
    }
    fn modulus_bits(&self) -> usize {
        self.n.bit_len()
    }
    fn raw_public_in_place(&self, buf: &mut [u8]) {
        // `e` and `m` are both public on every RSA public-key op (signature
        // verification, encryption), so the public-exponent modexp - sized to
        // `e`'s bit length instead of the modulus width - is the right tool. It
        // is still branchless and leaks nothing about a secret. (For e = 65537
        // this is ~17 squarings instead of ~2048.)
        self.mont
            .pow_public(&BoxedUint::from_be_bytes(buf), PublicExponent(&self.e))
            .write_be_bytes(buf);
    }
}

impl emsa::PublicModulus for BoxedRsaPublicKey {
    fn modulus_be_into(&self, out: &mut [u8]) {
        // `k`-wide big-endian `n`, matching the width of a validated signature
        // so the RSAVP1 `s < n` comparison in `emsa::verify_*` is over equal
        // lengths.
        self.n.write_be_bytes(out);
    }
}

impl RawPrivate for BoxedRsaPrivateKey {
    fn key_size(&self) -> usize {
        self.public.k
    }
    fn raw_private_in_place(&self, buf: &mut [u8], salt: &[u8; 16]) -> Result<(), Error> {
        let c_uint = BoxedUint::from_be_bytes(buf);
        raw_private_checked_boxed(self, &c_uint, salt)?.write_be_bytes(buf);
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/boxed.rs"]
mod tests;
