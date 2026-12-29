//! RSA work limits. Key size policy lives in RsaPolicy. The shared
//! sampler and sieve own DRAW_LIMIT and TRIAL_DIVISION_BOUND in
//! bignum::prime. MR_FIXED_SQUARINGS belongs to the arithmetic schedule.
use crate::bignum::prime::TrialDivision;

/// Miller-Rabin rounds for each prime. With independent uniform bases one composite
/// number passes them all with a probability of at most `4^-64 = 2^-128`, whichever
/// it is. The smaller counts of FIPS 186-5 table B.1 are averages over candidates
/// that are each drawn at random, which those of an incremental search are not.
pub(super) const ROUNDS: usize = 64;

/// How far an incremental search goes from its random start before it draws another
/// one. Among 1024-bit numbers a window has about 46 primes, and about 11 among
/// 4096-bit ones, the largest that a public key is made of.
pub(super) const WINDOW: u64 = 1 << 15;
const _: () = assert!(WINDOW > 0 && WINDOW <= TrialDivision::DELTA_LIMIT);

/// Windows without a prime before the source is given up. At 4096 bits a healthy
/// one gets there with a probability of about `e^-92`, estimated from the density
/// of primes. A stuck source draws the same window every time, and each costs
/// thousands of exponentiations.
pub(super) const WINDOWS: usize = 8;

/// Pairs of primes that are tried for a public exponent coprime to `φ(n)`. With
/// 65537 one in 32768 pairs is not. The small divisors of other exponents make
/// that more frequent.
pub(super) const PAIRS: usize = 512;

/// Pairs that the cache of a key hands out for one full derivation (a fresh base and
/// its inverse): that one, and those it is updated to by squaring and a per-operation
/// multiplier.
pub(super) const REFRESH_INTERVAL: u32 = 64;

/// Stop a single derivation after repeated rejection. Independent of
/// the number of operations that can use a successful derivation.
pub(super) const BLINDER_ATTEMPTS: u32 = 64;
const _: () = assert!(BLINDER_ATTEMPTS > 0 && REFRESH_INTERVAL > 0 && WINDOWS > 0 && PAIRS > 0);
