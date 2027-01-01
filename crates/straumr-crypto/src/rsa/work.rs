//! RSA work limits, which hold for every key. Which sizes of modulus a caller takes within
//! them is in [`ModulusSizes`](super::ModulusSizes). The shared
//! sampler in `rng::sample` and the sieve in `bignum::prime` have bounds of
//! their own.
use super::Error;
use crate::bignum::prime::TrialDivision;

/// The smallest modulus that the arithmetic takes, in bits.
pub(super) const MIN_MODULUS_BITS: u32 = 256;

/// The largest modulus, in bits. Every Montgomery multiplication is quadratic in the width
/// of the modulus, so an unbounded one is a CPU-exhaustion lever on anything that parses
/// keys of a peer.
pub(super) const MAX_MODULUS_BITS: u32 = 16384;

/// The largest public exponent, in bits. The public operation costs one squaring per
/// bit of `e`, so without a cap an SPKI carrying `e ≈ n` makes every verification as
/// expensive as a private operation. FIPS 186-5 §A.1.1 bounds `e` below `2^256`; real
/// exponents are 3, 17 or 65537.
pub(super) const MAX_EXPONENT_BITS: usize = 256;

/// The most factors of a private key (RFC 8017 §3.2 `u`, counting `p` and `q`). The RFC
/// sets no limit; OpenSSL generates at most five. Each costs a Montgomery context.
pub(super) const MAX_PRIMES: usize = 8;

/// Refuses a key with more than [`MAX_PRIMES`]. A reader asks for each factor before it reads
/// it, and the assembly of a key asks again, whoever made the parts.
pub(super) fn check_prime_count(observed: usize) -> Result<(), Error> {
    if observed > MAX_PRIMES {
        return Err(Error::PrimeCount {
            observed,
            max: MAX_PRIMES,
        });
    }
    Ok(())
}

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
