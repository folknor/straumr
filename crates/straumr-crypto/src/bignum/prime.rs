//! Trial division and Miller-Rabin for runtime-sized integers, as RSA key
//! generation (`rsa::keygen`) uses them.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::uint::{
    LIMB_BITS, Limb, mod_small_limbs, mod_u32_with_recip, recip_u32, trailing_zeros_step,
};
use super::{BoxedMontModulus, BoxedUint, SecretExponent};
use crate::ct::{Choice, ConstantTimeEq, ConstantTimeLess};
use crate::rng::{RngCore, RngError};
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum DrawError {
    Source(RngError),
    Exhausted,
}

use crate::zeroize::Zeroizing;
use alloc::vec::Vec;

/// Exclusive upper bound of the trial-division sieve: every odd prime below
/// `2^14 = 16384` (1899 of them) is tried before the first Miller-Rabin
/// round. A random odd composite has a small factor with probability
/// `1 − 2·∏(1 − 1/p) ≈ 88%` (Mertens), so most composites - including the
/// bulk of the candidates RSA key generation draws - are rejected for a few
/// hundred `u128` divisions instead of a full-width modular exponentiation.
const TRIAL_DIVISION_BOUND: u64 = 1 << 14;

/// The trial-division table: every odd prime below [`TRIAL_DIVISION_BOUND`]
/// with its 64-bit reciprocal, so reducing a residue by a prime is one
/// multiply (no division instruction, and no reciprocal recomputed per
/// candidate).
pub(crate) struct TrialDivision {
    primes: Vec<u64>,
    recips: Vec<u64>,
}

impl TrialDivision {
    /// Sieves the odd primes below [`TRIAL_DIVISION_BOUND`] (Eratosthenes,
    /// ~16 KiB of scratch and ~20 µs) and precomputes their reciprocals.
    /// Negligible next to one modular exponentiation, but not next to the
    /// trial division of one candidate, so a candidate loop builds it once.
    pub(crate) fn new() -> Self {
        let bound = TRIAL_DIVISION_BOUND as usize;
        let mut composite = alloc::vec![false; bound];
        let mut primes = Vec::with_capacity(2000);
        // Odd numbers only: 2 is handled by the caller's parity check, and
        // stepping by `2 * i` keeps the marking on odd multiples.
        for i in (3..bound).step_by(2) {
            if composite[i] {
                continue;
            }
            primes.push(i as u64);
            let mut j = i * i;
            while j < bound {
                composite[j] = true;
                j += 2 * i;
            }
        }
        let recips = primes.iter().map(|&p| recip_u32(p)).collect();
        TrialDivision { primes, recips }
    }

    /// The primes, ascending.
    #[cfg(test)]
    pub(crate) fn primes(&self) -> &[u64] {
        &self.primes
    }

    /// `n mod p` for every prime `p` of the table, as the sieve's residues.
    ///
    /// The primes are packed into products below `2^32` (as many consecutive
    /// primes as fit) so each product costs one Horner pass over the limbs;
    /// the residue is then reduced modulo each prime of the batch. Both
    /// reductions are multiply-by-reciprocal, so no division instruction
    /// sees `n`.
    pub(crate) fn residues(&self, n: &[Limb]) -> Vec<u32> {
        let mut res = Vec::with_capacity(self.primes.len());
        let mut i = 0;
        while i < self.primes.len() {
            // Greedily extend the batch while the product stays below 2^32.
            let mut product: u64 = 1;
            let start = i;
            while i < self.primes.len() && product * self.primes[i] < (1 << 32) {
                product *= self.primes[i];
                i += 1;
            }
            let rem = mod_small_limbs(n, product);
            for (&p, &c) in self.primes[start..i].iter().zip(&self.recips[start..i]) {
                res.push(mod_u32_with_recip(rem, p, c) as u32);
            }
        }
        res
    }

    /// Exclusive upper bound on the offset accepted by `passes`.
    pub(crate) const DELTA_LIMIT: u64 = 1 << 31;

    /// Whether `n₀ + delta` has no prime factor in the table, from the
    /// residues `res = residues(n₀)` and a `delta` below [`Self::DELTA_LIMIT`]. Branch-free over
    /// the table (the verdict is public: a rejected candidate is discarded).
    pub(crate) fn passes(&self, res: &[u32], delta: u64) -> bool {
        let mut any_zero: u64 = 0;
        for ((&p, &c), &r) in self.primes.iter().zip(&self.recips).zip(res) {
            let m = mod_u32_with_recip(r as u64 + delta, p, c);
            // Top bit set iff m == 0 (m < 2^32, so m − 1 wraps only from 0).
            any_zero |= m.wrapping_sub(1) >> 63;
        }
        crate::ct::declassify(any_zero) == 0
    }
}

/// The powers `a^(d·2^j)` that a Miller-Rabin round always looks at: `a^d` itself,
/// and 63 squarings. All but one in 2^64 random candidates need fewer, so the number
/// of squarings does not say how often 2 divides `n − 1`.
const MR_FIXED_SQUARINGS: u32 = 64;

/// `(d, s)` with `x = d · 2^s` and `d` odd, without branching on `x`.
fn split_pow2(x: &BoxedUint) -> (BoxedUint, u32) {
    let mut s = 0u32;
    let mut still_zero = 1u64;
    for &limb in x.as_limbs() {
        trailing_zeros_step(limb, &mut s, &mut still_zero);
    }
    let width = x.limbs() * LIMB_BITS;
    let mut d = x.clone();
    let mut k = 0;
    while (1usize << k) < width {
        let shifted = d.shr_bits(1 << k);
        d = BoxedUint::conditional_select(&shifted, &d, Choice::from_bit(((s >> k) & 1) as u8));
        k += 1;
    }
    (d, s)
}

/// The Miller-Rabin test of an odd `n ≥ 5` that no small prime divides: `rounds`
/// random bases, each `a^d` by the constant-time ladder bounded by the (public)
/// width of `n`, then the fixed number of Montgomery-domain squarings.
///
/// A composite `n` passes one round with a probability of at most 1/4, whichever it
/// is, since the bases are uniform and independent of it.
///
/// The verdict is public, but the work done on a candidate that *passes* is
/// shaped independently of its value (no division instruction, branch-free
/// `n − 1 = d·2^s` split, a fixed number of squarings per round): a candidate that
/// becomes a key must not have revealed bits of itself through the test's timing,
/// while a rejected one is discarded. There are two exceptions: the bases that are
/// drawn anew because they are out of range, see [`random_base`], and the squarings
/// added for a candidate where 2^65 divides `n − 1`.
pub(crate) fn miller_rabin<R: RngCore>(
    n: &BoxedUint,
    rng: &mut R,
    rounds: usize,
) -> Result<bool, DrawError> {
    let one = BoxedUint::from_u64(1);
    let n_minus_1 = n.sub(&one);
    let (d, s) = split_pow2(&n_minus_1);

    let modulus = BoxedMontModulus::new(n);
    // The squarings stay in the Montgomery domain (one CIOS squaring each,
    // against `mul_mod`'s two multiplies), compared with M(n - 1).
    let n_minus_1_m = modulus.to_mont(&n_minus_1);
    // `d < n`, so the modulus's (public) width bounds the ladder.
    for _ in 0..rounds {
        let a = random_base(&n_minus_1, rng)?;
        let x = modulus.pow(&a, SecretExponent(&d));
        let mut pass = x.ct_eq(&one) | x.ct_eq(&n_minus_1);
        let mut x = modulus.to_mont(&x);
        for j in 1..MR_FIXED_SQUARINGS {
            x = modulus.mont_sqr(&x);
            pass |= j.ct_lt(&s) & x.ct_eq(&n_minus_1_m);
        }
        // The rare tail (`2^65 | n − 1`, probability 2^-64 for a random
        // candidate): whether it runs is the one bit this test reveals about
        // a kept candidate, declassified here. Its length does not depend on
        // `s`: it squares up to the full width, masked by `j < s`.
        if crate::ct::declassify(s > MR_FIXED_SQUARINGS) {
            for j in MR_FIXED_SQUARINGS..(n.limbs() * LIMB_BITS) as u32 {
                x = modulus.mont_sqr(&x);
                pass |= j.ct_lt(&s) & x.ct_eq(&n_minus_1_m);
            }
        }
        // A witness rejects the candidate: a public verdict.
        if !pass.declassify() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A uniformly random base in `[2, n − 2]` for an odd `n ≥ 5`, by rejection as in
/// FIPS 186-5 B.3.1: to reduce a longer draw would make some bases more likely than
/// others, and the bound on composites counts bases. How many draws it takes is
/// public. It depends on the highest bits of `n` as a whole and on nothing finer.
///
/// For an `n` of any size that matters about half the draws or more are in range, and
/// the sampler gives up at its retry limit.
fn random_base<R: RngCore>(n_minus_1: &BoxedUint, rng: &mut R) -> Result<BoxedUint, DrawError> {
    uniform_below(2, n_minus_1, rng)
}

pub(crate) const DRAW_LIMIT: usize = 128;

/// Uniform in [low, upper). Mask unused bits before rejection so even a
/// 521-bit order accepts about half the draws or more. Both comparisons
/// run before revealing the verdict, independent of the accepted scalar.
pub(crate) fn uniform_below<R: RngCore>(
    low: u64,
    upper: &BoxedUint,
    rng: &mut R,
) -> Result<BoxedUint, DrawError> {
    let lower = BoxedUint::from_u64(low);
    draw(upper.public_bit_len(), rng, |bytes| {
        let base = BoxedUint::from_be_bytes(bytes);
        (!base.ct_lt(&lower) & base.ct_lt(upper))
            .declassify()
            .then_some(base)
    })
}

/// Draws numbers of at most `bits` bits, big-endian, until `accept` makes something of one,
/// or [`DRAW_LIMIT`] is reached. Every number is as likely as another, so if `accept` goes by
/// the number alone and takes each for something else, so is every result. How many
/// were refused is public.
///
/// The highest bits are cut off here. The nonces of RFC 6979 lose the lowest instead, so they do
/// not come from here.
pub(crate) fn draw<T, R: RngCore>(
    bits: usize,
    rng: &mut R,
    accept: impl Fn(&[u8]) -> Option<T>,
) -> Result<T, DrawError> {
    let mut bytes = Zeroizing::new(alloc::vec![0u8; bits.div_ceil(8)]);
    for _ in 0..DRAW_LIMIT {
        rng.try_fill_bytes(&mut bytes).map_err(DrawError::Source)?;
        if !bits.is_multiple_of(8) {
            bytes[0] &= (1 << (bits % 8)) - 1;
        }
        if let Some(accepted) = accept(&bytes) {
            return Ok(accepted);
        }
    }
    Err(DrawError::Exhausted)
}

/// Whether `n` is prime, for tests: exact for the small numbers that key generation
/// never asks about, and Miller-Rabin above them.
#[cfg(test)]
pub(crate) fn is_prime<R: RngCore>(n: &BoxedUint, rng: &mut R, rounds: usize) -> bool {
    // Every composite below the square of the bound has a factor below it.
    const EXACT_BITS: usize = {
        assert!(TRIAL_DIVISION_BOUND.is_power_of_two());
        2 * TRIAL_DIVISION_BOUND.ilog2() as usize
    };
    let table = TrialDivision::new();
    if n.bit_len() <= 1 {
        return false;
    }
    let is = |p: &u64| *n == BoxedUint::from_u64(*p);
    if is(&2) || table.primes.iter().any(is) {
        return true;
    }
    n.is_odd()
        && table.passes(&table.residues(n.as_limbs()), 0)
        && (n.bit_len() <= EXACT_BITS || miller_rabin(n, rng, rounds).unwrap())
}

/// Compare both residues and incremental decisions with plain u128 arithmetic.
#[cfg(test)]
pub(crate) fn check_sieve_offsets(deltas: &(impl Iterator<Item = u64> + Clone)) {
    let td = TrialDivision::new();
    let primes = td.primes();
    for start in [
        0x9E37_79B9_7F4A_7C15u128,
        0xD1B5_4A32_D192_ED03_FFFF_FFFF_FFFF_FFF1,
    ] {
        let limbs = [start as u64, (start >> 64) as u64];
        let residues = td.residues(&limbs);
        for (i, &p) in primes.iter().enumerate() {
            assert_eq!(u128::from(residues[i]), start % u128::from(p));
        }
        for delta in deltas.clone() {
            let n = start + u128::from(delta);
            assert_eq!(
                td.passes(&residues, delta),
                primes.iter().all(|&p| !n.is_multiple_of(u128::from(p)))
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::test_util::FixtureDrbg;

    #[test]
    fn settings_final_draw() {
        for success in [false, true] {
            let calls = core::cell::Cell::new(0);
            let result = draw(8, &mut rng(), |_| {
                calls.set(calls.get() + 1);
                (success && calls.get() == DRAW_LIMIT).then_some(())
            });
            assert_eq!(calls.get(), DRAW_LIMIT);
            assert_eq!(
                result,
                if success {
                    Ok(())
                } else {
                    Err(DrawError::Exhausted)
                }
            );
        }
    }

    fn rng() -> FixtureDrbg<Sha256> {
        crate::test_util::drbg(b"bignum-prime-test-seed", b"nonce")
    }

    /// Plain trial-division primality for the test oracle (u64 range).
    fn is_prime_u64(n: u64) -> bool {
        if n < 2 {
            return false;
        }
        let mut d = 2u64;
        while d * d <= n {
            if n.is_multiple_of(d) {
                return false;
            }
            d += 1;
        }
        true
    }

    #[test]
    fn sieve_matches_trial_division() {
        let td = TrialDivision::new();
        let primes = td.primes();
        assert_eq!(primes.len(), 1899, "odd primes below 2^14");
        assert_eq!(primes[0], 3);
        assert_eq!(*primes.last().unwrap(), 16381);
        for w in primes.windows(2) {
            assert!(w[0] < w[1]);
        }
        for &p in primes {
            assert!(is_prime_u64(p), "{p} in sieve output but composite");
        }
        // The second start carries into the high limb at delta 16.
        check_sieve_offsets(&(0..400).step_by(2));
        let expected = (3..TRIAL_DIVISION_BOUND)
            .filter(|&n| is_prime_u64(n))
            .count();
        assert_eq!(primes.len(), expected);
    }

    #[test]
    fn is_prime_is_exact_for_small_values() {
        let mut r = rng();
        for n in 0..3000u64 {
            assert_eq!(
                is_prime(&BoxedUint::from_u64(n), &mut r, 4),
                is_prime_u64(n),
                "n = {n}"
            );
        }
        // Around the sieve bound and above the exact-decision range.
        let square = TRIAL_DIVISION_BOUND.pow(2);
        for n in [
            16381u64,
            16383,
            16411,
            16411 * 16417,
            square - 1,
            square,
            square + 1,
        ] {
            assert_eq!(
                is_prime(&BoxedUint::from_u64(n), &mut r, 8),
                is_prime_u64(n),
                "n = {n}"
            );
        }
        // 2^61 − 1 is prime; 2^127 − 1 too.
        assert!(is_prime(
            &BoxedUint::from_u64(2_305_843_009_213_693_951),
            &mut r,
            8
        ));
        let m127 = BoxedUint::from_limbs(alloc::vec![u64::MAX, u64::MAX >> 1]);
        assert!(is_prime(&m127, &mut r, 8));
        // A product of two primes above the trial-division bound must be
        // rejected by Miller-Rabin proper.
        assert!(!is_prime(
            &BoxedUint::from_u64(4_294_967_291 * 4_294_967_279),
            &mut r,
            8
        ));
    }

    /// Products of two primes that nothing but Miller-Rabin refuses, among them one of
    /// the kind `(2k + 1)(4k + 1)` for an odd k, where nearly one base in four does not
    /// tell, the most there can be.
    #[test]
    fn composites_without_small_factors_are_refused() {
        let mut r = rng();
        let mut k = (1 << 20) + 1;
        while !(is_prime_u64(2 * k + 1) && is_prime_u64(4 * k + 1)) {
            k += 2;
        }
        for n in [(2 * k + 1) * (4 * k + 1), 4_294_967_291 * 4_294_967_279] {
            assert!(!miller_rabin(&BoxedUint::from_u64(n), &mut r, 32).unwrap());
        }
    }

    /// A prime goes through every round that was asked for, each with a base of its
    /// own. Next to no draw is out of range below 2^521 - 1.
    #[test]
    fn a_prime_goes_through_every_round() {
        struct Counted(FixtureDrbg<Sha256>, usize);
        impl RngCore for Counted {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                self.1 += 1;
                self.0.try_fill_bytes(dest)
            }
        }
        let mut limbs = alloc::vec![u64::MAX; 9];
        limbs[8] = (1 << 9) - 1;
        let prime = BoxedUint::from_limbs(limbs);
        let mut source = Counted(rng(), 0);
        assert!(miller_rabin(&prime, &mut source, 64).unwrap());
        assert_eq!(source.1, 64);
    }

    /// Every base from 2 to n - 2 comes up, and no other.
    #[test]
    fn bases_are_drawn_from_the_whole_range() {
        let mut r = rng();
        let mut seen = [0u32; 19];
        for _ in 0..3200 {
            let base = random_base(&BoxedUint::from_u64(18), &mut r).unwrap();
            seen[base.as_limbs()[0] as usize] += 1;
        }
        assert_eq!((seen[0], seen[1], seen[18]), (0, 0, 0));
        // 200 each on average, and a standard deviation of about 14.
        assert!(
            seen[2..18].iter().all(|n| (100..300).contains(n)),
            "{seen:?}"
        );
    }
}
