//! Random prime generation for test-only RSA key generation. The
//! Miller-Rabin test itself lives in `bignum::prime`, shared with parameter
//! validation; both key types generate through [`random_prime_boxed`].

use crate::bignum::prime::is_prime_boxed_with;
use crate::bignum::prime::{TrialDivision, miller_rabin_boxed};
use crate::bignum::{SIEVE_MIN_BITS, SIEVE_WINDOW};
use crate::rng::RngCore;
use crate::zeroize::Zeroizing;

/// Masks `limbs` so only the low `bits` bits can be set.
fn mask_to_bits(limbs: &mut [u64], bits: usize) {
    for (i, limb) in limbs.iter_mut().enumerate() {
        let low = i * 64;
        if low >= bits {
            *limb = 0;
        } else if low + 64 > bits {
            let keep = bits - low; // 1..=63
            *limb &= (1u64 << keep) - 1;
        }
    }
}

/// The minimum number of Miller-Rabin rounds a `bits`-bit RSA prime
/// candidate is tested with, regardless of what the caller asked for.
///
/// `rounds = 0` (or 1, or 2) accepts composites with overwhelming
/// probability, and the round count reaches the prime generator from the
/// `generate` APIs - a caller who passes 0, whether by mistake or to
/// "speed up" key generation, must not end up with a composite modulus. The
/// floors below meet or exceed the FIPS 186-5 Table B.1 minimums for RSA
/// prime generation (which bottom out around 4-5 rounds for 1024-bit and
/// larger primes, at a 2⁻¹⁰⁰ error target) and add margin at the small,
/// non-RSA-sized values the table does not cover, where each round is cheap
/// anyway. Callers asking for *more* rounds always get what they asked for.
pub(crate) const fn min_mr_rounds(bits: usize) -> usize {
    if bits >= 1024 {
        5
    } else if bits >= 512 {
        8
    } else if bits >= 256 {
        16
    } else if bits >= 128 {
        24
    } else {
        32
    }
}

/// Generates a random (probable) prime of exactly `bits` bits as a
/// [`BoxedUint`](crate::bignum::BoxedUint). The top two bits and bit 0 are
/// forced set: bit 0 makes it odd, and setting both `bits-1` and `bits-2`
/// ensures the product of two such primes is a full `2*bits`-bit modulus
/// (the standard RSA construction).
///
/// `rounds` is clamped up to a size-appropriate floor (FIPS 186-5 Table B.1;
/// see [`min_mr_rounds`]), so a caller passing 0 still gets a properly
/// tested prime.
///
/// # Panics
/// Panics if `bits < 2` - the two forced top bits need two bit positions
/// (the index arithmetic below would underflow otherwise).
pub(crate) fn random_prime_boxed<R: RngCore>(
    rng: &mut R,
    bits: usize,
    rounds: usize,
) -> crate::bignum::BoxedUint {
    use crate::bignum::BoxedUint;
    assert!(bits >= 2, "random_prime_boxed: bits must be >= 2");
    let rounds = rounds.max(min_mr_rounds(bits));
    let nlimbs = bits.div_ceil(64);
    // Sieve the trial-division primes once for the whole candidate loop.
    let td = TrialDivision::new();
    let draw = |rng: &mut R| {
        let mut limbs = alloc::vec![0u64; nlimbs];
        for limb in &mut limbs {
            *limb = rng.next_u64();
        }
        mask_to_bits(&mut limbs, bits);
        limbs[(bits - 1) / 64] |= 1 << ((bits - 1) % 64);
        limbs[(bits - 2) / 64] |= 1 << ((bits - 2) % 64);
        limbs[0] |= 1;
        limbs
    };
    if bits <= SIEVE_MIN_BITS {
        // Tiny sizes: the sieve would reject the primes of its own table.
        loop {
            let candidate = BoxedUint::from_limbs(draw(rng));
            if is_prime_boxed_with(&candidate, rng, rounds, &td) {
                return candidate;
            }
        }
    }
    // Incremental search from a random start (see `SIEVE_WINDOW`): the
    // residues of the start decide each `n₀ + 2k` with one multiply per
    // prime, and only the survivors get a Miller-Rabin round.
    loop {
        // The window start is the prime minus `delta < SIEVE_WINDOW`, and its
        // residues determine it by CRT: neither may go back to the allocator
        // intact. Both are wiped when the window ends, whether by a redraw,
        // by returning the prime, or by a panic unwinding out of the RNG.
        let start = Zeroizing::new(draw(rng));
        let res = Zeroizing::new(td.residues(&start));
        let mut delta: u64 = 0;
        while delta < SIEVE_WINDOW {
            if td.passes(&res, delta) {
                // n₀ + delta in place, tracking the carry out of the width.
                // (A plain `Vec` copy: it moves into the self-wiping
                // `BoxedUint` below without being reallocated.)
                let mut limbs = start.to_vec();
                let mut carry = delta;
                for limb in &mut limbs {
                    let (s, c) = limb.overflowing_add(carry);
                    *limb = s;
                    carry = c as u64;
                }
                let candidate = BoxedUint::from_limbs(limbs);
                // The window must not run past `bits` bits (the forced top
                // bits make that need `delta ≥ 2^(bits−2)`, impossible for
                // `bits > 32`, but checked rather than argued): a public
                // redraw verdict.
                let overflow = crate::ct::Choice::from(u8::from(carry != 0))
                    | !candidate.shr_bits(bits).ct_is_zero();
                if overflow.declassify() {
                    break;
                }
                if miller_rabin_boxed(&candidate, rng, rounds) {
                    return candidate;
                }
            }
            delta += 2;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::BoxedUint;
    use crate::bignum::prime::is_prime_boxed;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn rng() -> HmacDrbg<Sha256> {
        HmacDrbg::new(b"prime-test-seed", b"nonce", &[])
    }

    #[test]
    fn known_primes_and_composites() {
        let mut r = rng();
        let prime =
            |v: u64, r: &mut HmacDrbg<Sha256>| is_prime_boxed(&BoxedUint::from_u64(v), r, 20);
        // Primes, 2^61 - 1 a Mersenne prime.
        assert!(prime(2, &mut r));
        assert!(prime(7919, &mut r));
        assert!(prime(2_305_843_009_213_693_951, &mut r));
        // Composites: 70747 = 263 * 269, then an even number above 2.
        for v in [0u64, 1, 7917, 70747, 7918] {
            assert!(!prime(v, &mut r), "{v}");
        }
    }

    /// BN-5: `bits = 1` used to underflow the `bits - 2` bit index.
    #[test]
    #[should_panic(expected = "bits must be >= 2")]
    fn random_prime_boxed_rejects_tiny_bits() {
        let mut r = rng();
        let _ = random_prime_boxed(&mut r, 1, 4);
    }

    /// `rounds = 0` must not produce a composite: the generator clamps the
    /// caller's round count up to the size-appropriate FIPS floor.
    #[test]
    fn random_prime_boxed_clamps_zero_rounds() {
        let mut r = rng();
        for bits in [96usize, 128] {
            let p = random_prime_boxed(&mut r, bits, 0);
            assert!(is_prime_boxed(&p, &mut r, 40), "composite at {bits} bits");
        }
        assert!(min_mr_rounds(1024) >= 5);
        assert!(min_mr_rounds(512) >= min_mr_rounds(1024));
        assert!(min_mr_rounds(64) >= min_mr_rounds(512));
    }

    #[test]
    fn random_prime_boxed_small_sizes() {
        let mut r = rng();
        for bits in [2usize, 3, 8, 64, 65, 96, 128] {
            let p = random_prime_boxed(&mut r, bits, 8);
            assert_eq!(p.bit_len(), bits);
            assert!(p.is_odd());
            assert!(is_prime_boxed(&p, &mut r, 8));
        }
    }
}
