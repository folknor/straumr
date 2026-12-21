//! Runtime-sized RSA keys.
//!
//! [`BoxedRsaPublicKey`]/[`BoxedRsaPrivateKey`] hold their modulus as a
//! [`BoxedUint`], so they accept keys of a size only known at runtime (e.g.
//! parsed from a certificate). They share the EMSA padding code in
//! [`super::emsa`] with the const-generic keys, so PKCS#1 v1.5 and PSS behave
//! identically.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use alloc::vec;
use alloc::vec::Vec;

use super::emsa::{self, RawPrivate, RawPublic};
use super::private_op::{
    BlindingCache, BoxedRsaCrt, derive_blinding_boxed, derive_crt_boxed, raw_private_blinded_boxed,
};
use super::{Error, Pkcs1Digest, PssShake};
use crate::bignum::{BoxedMontModulus, BoxedUint, PublicExponent};
use crate::ct::ConstantTimeEq;
use crate::hash::Digest;
use crate::rng::RngCore;
use core::sync::atomic::{AtomicU32, Ordering};

/// A runtime-sized RSA public key.
#[derive(Clone, Debug)]
pub struct BoxedRsaPublicKey {
    pub(super) n: BoxedUint,
    pub(super) e: BoxedUint,
    mont: BoxedMontModulus,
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
/// PKCS#8 parsers and by
/// [`from_components_with_other_primes`](Self::from_components_with_other_primes);
/// the extra primes are kept, the private operation runs the `u`-prime CRT
/// (RFC 8017 §5.1.2 step 2.b, Garner) under the same blinding and fault
/// check as the two-prime path, and the key re-serializes as `version = 1`.
/// Generating multi-prime keys is not supported. The public key is `(n, e)`
/// as always.
///
/// # Side-channel protection
///
/// When the prime factors are known the raw private operation runs Coron's
/// base blinding (see [`RsaPrivateKey`](super::RsaPrivateKey) for the full
/// recipe). The blinder is `HMAC-SHA256(seed, counter ‖ salt ‖ c)` - keyed by
/// a digest of `d`, so unpredictable without the private key, mixed with a
/// per-key operation counter, so replaying a ciphertext does not replay a
/// byte-identical computation, and with a random salt (fresh per operation
/// where the target has an OS CSPRNG, else per key instance) so that the
/// sequence is not predictable from the counter alone and clones / forks do
/// not replay each other. That freshness is what stops an attacker from
/// averaging many traces of the same exponentiation; without it the residual
/// data-dependent signal accumulates coherently while noise falls as
/// `1/√N`. This does not make the exponentiation trace-proof, it removes the
/// replay primitive.
///
/// Keys imported with [`from_components`](Self::from_components) (no primes)
/// fall back to plain `c^d mod n`; the constant-time Montgomery ladder still
/// applies, but base-blinding cannot.
pub struct BoxedRsaPrivateKey {
    pub(super) n: BoxedUint,
    pub(super) e: BoxedUint,
    pub(super) d: BoxedUint,
    pub(super) p: BoxedUint,
    pub(super) q: BoxedUint,
    /// The primes beyond `p` and `q` of a multi-prime key (RFC 8017 §3.2
    /// `r_3 ... r_u`, in `otherPrimeInfos` order); empty for a two-prime key.
    pub(super) other_primes: Vec<BoxedUint>,
    pub(super) mont: BoxedMontModulus,
    pub(super) k: usize,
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
            n: self.n.clone(),
            e: self.e.clone(),
            d: self.d.clone(),
            p: self.p.clone(),
            q: self.q.clone(),
            other_primes: self.other_primes.clone(),
            mont: self.mont.clone(),
            k: self.k,
            phi_n_minus_1: self.phi_n_minus_1.clone(),
            crt: self.crt.clone(),
            blinding_seed: self.blinding_seed,
            blind_counter: AtomicU32::new(self.blind_counter.load(Ordering::Relaxed)),
            // An empty blinding cache: the clone's blinders diverge from
            // the original's through each operation's salt.
            blind_cache: BlindingCache::new(self.mont.limbs()),
        }
    }
}

// Manual impl instead of `#[derive(Debug)]`: the derive printed `d`, `p`,
// `q`, `phi_n_minus_1`, the CRT parameters, and the blinding seed - a whole
// private key leaked into any log line that formats the struct. Only the
// public half is shown. (Kept as an impl rather than dropped entirely:
// removing the trait bound would be a breaking change for downstream code
// that formats key-bearing containers.)
impl core::fmt::Debug for BoxedRsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoxedRsaPrivateKey")
            .field("n", &self.n)
            .field("e", &self.e)
            .field("k", &self.k)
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
use super::RsaPolicy;

/// Checks the modulus size against `policy`.
fn check_modulus_size(n: &BoxedUint, policy: &RsaPolicy) -> Result<(), Error> {
    if (policy.min_bits..=policy.max_bits).contains(&n.bit_len()) {
        Ok(())
    } else {
        Err(Error::InvalidLength)
    }
}

pub(super) fn validate_public_params(
    n: &BoxedUint,
    e: &BoxedUint,
    policy: &RsaPolicy,
) -> Result<(), Error> {
    check_modulus_size(n, policy)?;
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
        return Err(Error::InvalidKey);
    }
    if !public_exponent_shape(e, policy) || !e.lt(n) {
        return Err(Error::InvalidKey);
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
    /// modulus size outside `policy` ([`Error::InvalidLength`]), a
    /// zero or even modulus or an exponent that fails the shape check (`e < 3`, `e`
    /// even, `e ≥ n`, or wider than `policy` allows: [`Error::InvalidKey`]).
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

    /// Verifies a PKCS#1 v1.5 signature over `msg`, hashing with `D`.
    pub fn verify_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (mut em, mut expected) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pkcs1v15::<D, _>(self, msg, sig, &mut em, &mut expected)
    }

    /// Verifies an RSA-PSS signature over `msg`, hashing with `D` and
    /// requiring the salt length to equal `D`'s output length (the strict
    /// TLS 1.3 / X.509 profile).
    pub fn verify_pss<D: Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_mgf::<D, D>(msg, sig)
    }

    /// [`verify_pss`](Self::verify_pss) with a distinct MGF1 hash: `D`
    /// hashes the message and fixes the expected salt length, `M` is the
    /// digest MGF1 unmasks the data block with. RFC 8017 §8.1 allows `M` to
    /// differ from `D`; the common case is `M == D`, which is
    /// [`verify_pss`](Self::verify_pss).
    pub fn verify_pss_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss::<D, M, _>(self, msg, sig, &mut em, &mut db)
    }

    /// Verifies an RSA-PSS signature over `msg`, requiring the salt to be
    /// exactly `salt_len` octets.
    pub fn verify_pss_with_salt_len<D: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        self.verify_pss_with_salt_len_mgf::<D, D>(msg, sig, salt_len)
    }

    /// [`verify_pss_with_salt_len`](Self::verify_pss_with_salt_len) with a
    /// distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the
    /// message hash `D`). The common case is `M == D`, which is
    /// [`verify_pss_with_salt_len`](Self::verify_pss_with_salt_len).
    pub fn verify_pss_with_salt_len_mgf<D: Digest, M: Digest>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss_with_salt_len::<D, M, _>(self, msg, sig, salt_len, &mut em, &mut db)
    }

    /// Verifies an RSASSA-PSS-SHAKE signature (RFC 8702) over `msg`: `X`
    /// (SHAKE128 or SHAKE256) is the hash and the mask generation function
    /// (squeezed directly, not through MGF1), and the salt must be
    /// `X::OUTPUT_LEN` octets (the RFC 8702 §3.1 profile).
    pub fn verify_pss_shake<X: PssShake>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pss_shake_with_salt_len::<X>(msg, sig, X::OUTPUT_LEN)
    }

    /// [`verify_pss_shake`](Self::verify_pss_shake) requiring the salt to be
    /// exactly `salt_len` octets.
    pub fn verify_pss_shake_with_salt_len<X: PssShake>(
        &self,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0u8; self.k], vec![0u8; self.k]);
        emsa::verify_pss_shake::<X, _>(self, msg, sig, Some(salt_len), &mut em, &mut db)
    }
}

impl BoxedRsaPrivateKey {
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
    pub fn from_components(n: BoxedUint, e: BoxedUint, d: BoxedUint) -> Self {
        let k = n.bit_len().div_ceil(8);
        let mont = BoxedMontModulus::new(&n);
        let p = BoxedUint::zero(1);
        let q = BoxedUint::zero(1);
        let (phi_n_minus_1, blinding_seed) = derive_blinding_boxed(&[&p, &q], &d);
        BoxedRsaPrivateKey {
            n,
            e,
            d,
            p,
            q,
            other_primes: Vec::new(),
            mont,
            k,
            phi_n_minus_1,
            crt: None,
            blinding_seed,
            blind_counter: AtomicU32::new(0),
            blind_cache: BlindingCache::new(k.div_ceil(8)),
        }
    }

    /// Builds a private key from `n`, `e`, `d` **and** the prime factors
    /// `p`/`q`, so base-blinding stays enabled (unlike
    /// [`from_components`](Self::from_components), which drops the primes and
    /// thus the blinding). Used by [`RsaPrivateKey::to_boxed`](crate::rsa::RsaPrivateKey::to_boxed)
    /// to convert a fixed-size key without losing its side-channel protection.
    ///
    /// Like the other component constructors this performs **no validation**;
    /// the components must already be a consistent, trusted key.
    /// [`from_crt_components`](Self::from_crt_components) is the checked
    /// form for components that are not.
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires an
    /// odd modulus).
    pub fn from_components_with_primes(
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
    /// rather than panic; a key whose primes do not actually factor `n` is
    /// caught by the per-operation fault check and served by the full-width
    /// `c^d mod n` path instead.
    ///
    /// # Panics
    /// Panics if `n` is even or zero (the Montgomery precomputation requires an
    /// odd modulus).
    pub fn from_components_with_other_primes(
        n: BoxedUint,
        e: BoxedUint,
        d: BoxedUint,
        p: BoxedUint,
        q: BoxedUint,
        other_primes: Vec<BoxedUint>,
    ) -> Self {
        let k = n.bit_len().div_ceil(8);
        let mont = BoxedMontModulus::new(&n);
        let (phi_n_minus_1, blinding_seed) = {
            let mut all: Vec<&BoxedUint> = alloc::vec![&p, &q];
            all.extend(other_primes.iter());
            derive_blinding_boxed(&all, &d)
        };
        let crt = derive_crt_boxed(&p, &q, &other_primes, &d);
        BoxedRsaPrivateKey {
            n,
            e,
            d,
            p,
            q,
            other_primes,
            mont,
            k,
            phi_n_minus_1,
            crt,
            blinding_seed,
            blind_counter: AtomicU32::new(0),
            blind_cache: BlindingCache::new(k.div_ceil(8)),
        }
    }

    /// The corresponding public key.
    pub fn public_key(&self) -> BoxedRsaPublicKey {
        BoxedRsaPublicKey::from_checked_components(self.n.clone(), self.e.clone())
    }

    /// The modulus.
    pub fn modulus(&self) -> &BoxedUint {
        &self.n
    }

    /// The private exponent `d`.
    pub fn private_exponent(&self) -> &BoxedUint {
        &self.d
    }

    /// `[n, e, d, p, q]` of a two-prime key (`p`, `q` zero when the key has
    /// none), or `None` for a multi-prime key: what the fixed-width
    /// [`RsaPrivateKey`](super::RsaPrivateKey) view over this key exposes.
    pub(super) fn two_prime_parts(&self) -> Option<[&BoxedUint; 5]> {
        self.other_primes
            .is_empty()
            .then_some([&self.n, &self.e, &self.d, &self.p, &self.q])
    }

    /// The prime factors `(p, q)`, or `None` for a key built with
    /// [`from_components`](Self::from_components) (which carries none).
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
        let mut out = vec![0u8; self.k];
        let salt = crate::rsa::private_op::ambient_salt();
        emsa::sign_pkcs1v15::<D, _>(self, msg, &salt, &mut out)?;
        Ok(out)
    }

    /// [`sign_pkcs1v15`](Self::sign_pkcs1v15) with the blinding salt drawn
    /// from `rng`. The signature is the same; a failing source is
    /// [`Error::Entropy`].
    pub fn sign_pkcs1v15_with_rng<D: Pkcs1Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        let salt = crate::rsa::private_op::salt_from(rng).map_err(Error::Entropy)?;
        emsa::sign_pkcs1v15::<D, _>(self, msg, &salt, &mut out)?;
        Ok(out)
    }

    /// Signs `msg` with RSA-PSS, hashing with `D` and a salt of `D`'s output
    /// length (the TLS 1.3 / X.509 profile).
    pub fn sign_pss<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_mgf::<D, D, R>(msg, rng)
    }

    /// [`sign_pss`](Self::sign_pss) with a distinct MGF1 hash: `D` hashes
    /// the message and sets the salt length, `M` is the digest MGF1 masks
    /// the data block with. RFC 8017 §8.1 allows `M` to differ from `D`; the
    /// common case is `M == D`, which is [`sign_pss`](Self::sign_pss).
    pub fn sign_pss_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        emsa::sign_pss::<D, M, _, R>(self, msg, rng, &mut out)?;
        Ok(out)
    }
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
        let out = self
            .mont
            .pow_public(&BoxedUint::from_be_bytes(buf), PublicExponent(&self.e))
            .to_be_bytes(self.k);
        buf.copy_from_slice(&out);
    }
}

impl emsa::PublicModulus for BoxedRsaPublicKey {
    fn modulus_be_into(&self, out: &mut [u8]) {
        // `k`-wide big-endian `n`, matching the width of a validated signature
        // so the RSAVP1 `s < n` comparison in `emsa::verify_*` is over equal
        // lengths.
        out.copy_from_slice(&self.n.to_be_bytes(self.k));
    }
}

impl RawPrivate for BoxedRsaPrivateKey {
    fn key_size(&self) -> usize {
        self.k
    }
    fn modulus_bits(&self) -> usize {
        self.n.bit_len()
    }
    fn raw_private_in_place(&self, buf: &mut [u8], salt: &[u8; 16]) {
        let c_uint = BoxedUint::from_be_bytes(buf);
        let out = crate::zeroize::Zeroizing::new(
            raw_private_blinded_boxed(self, &c_uint, salt).to_be_bytes(self.k),
        );
        buf.copy_from_slice(&out);
    }
}

#[cfg(test)]
#[path = "tests/boxed.rs"]
mod tests;
