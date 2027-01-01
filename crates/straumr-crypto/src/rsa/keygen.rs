//! RSA key generation: two random primes and the private exponent for them.
//!
//! The search for a prime starts at a random number and tries the odd numbers
//! after it, as OpenSSL and BoringSSL do. How many were tried, and how often the
//! search began anew, shows in the time it takes. What the Miller-Rabin test shows of a
//! prime that is kept is said at [`miller_rabin`].
//!
//! The searches for a prime, for a Miller-Rabin base and for a pair of primes are
//! bounded, so that a source that is stuck does not keep them going for ever. One
//! that is used up gives [`Error::Search`]. That is no test of the
//! source: a predictable one gives a key like any other.

use super::private_op::check;
use super::{GenerationError as Error, ModulusSizes, RsaPrivateKey, Search};
use crate::bignum::BoxedUint;
use crate::bignum::inverse::invert_public_exponent;
use crate::bignum::prime::{TrialDivision, miller_rabin};
use crate::ct::{Choice, ConstantTimeLess};
use crate::rng::sample::DrawError;
use crate::rng::{CryptoRng, RngError};
use alloc::vec::Vec;
use straumr_base::wipe::Zeroizing;

use super::work::{PAIRS, ROUNDS, WINDOW, WINDOWS};

impl RsaPrivateKey {
    /// Generates a new key with a modulus of exactly `bits` bits, one of
    /// [`ModulusSizes::GENERATION`], and the public exponent 65537. The two
    /// primes have half the bits each, or one more in the first for an odd size.
    /// Primes too close together to be safe are refused, and the finished key is
    /// checked with a private operation.
    ///
    /// This is slow, and its time varies: a fraction of a second for 2048 bits in
    /// an optimized build, and many times as much for each doubling or without
    /// optimization.
    ///
    /// # Errors
    /// * [`Error::ModulusBits`] for another size.
    /// * [`Error::Entropy`] if the source fails.
    /// * [`Error::Search`] if a bounded search fails.
    /// * [`Error::SelfCheck`] if the finished key does not pass its check.
    ///
    /// ```no_run
    /// use straumr_base::entropy::OsRng;
    /// use straumr_crypto::rsa::RsaPrivateKey;
    /// let key = RsaPrivateKey::try_generate(3072, &mut OsRng)?;
    /// # Ok::<_, straumr_crypto::rsa::GenerationError>(())
    /// ```
    pub fn try_generate<R: CryptoRng>(bits: u32, rng: &mut R) -> Result<Self, Error> {
        generate(
            bits,
            &BoxedUint::from_u64(65537),
            rng,
            ModulusSizes::GENERATION,
        )
    }
}

/// A key of a size among `sizes` and with any exponent, which the caller has checked: `e` is
/// odd, at least 3 and below `2^(bits - 1)`.
pub(super) fn generate<R: CryptoRng>(
    bits: u32,
    e: &BoxedUint,
    rng: &mut R,
    sizes: ModulusSizes,
) -> Result<RsaPrivateKey, Error> {
    if !sizes.contains(bits) {
        return Err(Error::ModulusBits {
            bits,
            allowed: sizes,
        });
    }
    let bits = bits as usize;
    let one = BoxedUint::from_u64(1);
    let table = TrialDivision::new();
    // An odd size splits as ⌈bits/2⌉ + ⌊bits/2⌋. With the top two bits of
    // each prime forced, p·q ≥ (3/4)·2^p_bits · (3/4)·2^q_bits
    // = (9/16)·2^bits > 2^(bits−1), so `n` has exactly `bits` bits.
    let p_bits = bits.div_ceil(2);
    let q_bits = bits / 2;
    let mut too_close = alloc::vec![0u64; q_bits.div_ceil(64)];
    too_close[(q_bits - 100) / 64] = 1 << ((q_bits - 100) % 64);
    let too_close = BoxedUint::from_slice(&too_close);
    for _ in 0..PAIRS {
        let prime_p = random_prime(rng, p_bits, &table)?;
        let prime_q = random_prime(rng, q_bits, &table)?;
        let (p, q) = (prime_p.arithmetic(), prime_q.arithmetic());
        // FIPS 186-5 A.1.3: |p − q| > 2^(bits/2 − 100), or the modulus can be
        // factored with Fermat's method. Primes of different sizes are always
        // further apart. Between two of the same size a random source gets here
        // about once in 2^97 pairs, and a stuck one with every pair, where another
        // pair would cost a lot and be the same.
        //
        // Both differences are computed and one is selected, so which prime is
        // larger steers no branch.
        let diff = BoxedUint::conditional_select(&q.sub(p), &p.sub(q), p.ct_lt(q));
        if (!too_close.ct_lt(&diff)).declassify() {
            return Err(Error::Search(Search::Pair));
        }
        let phi = p.sub(&one).mul(&q.sub(&one));
        // That `e` has no inverse shows in another pair being drawn, and the
        // primes it was about are gone.
        let (d, invertible) = invert_public_exponent(e, &phi);
        if invertible.declassify() {
            let n = p.mul(q).into_secret().declassify();
            let key = RsaPrivateKey::assemble(
                super::key::CheckedPublicParts::new(n, e.clone(), sizes)
                    .map_err(|_| Error::SelfCheck)?,
                d.into_secret(),
                super::Factors {
                    p: prime_p,
                    q: prime_q,
                    others: Vec::new(),
                },
                super::key::CrtInput::Generated,
            )
            .map_err(|_| Error::SelfCheck)?;
            check(&key, rng).map_err(|e| match e {
                super::SignError::Entropy(e) => Error::Entropy(e),
                super::SignError::BlindingExhausted => Error::Search(Search::Blinder),
                _ => Error::SelfCheck,
            })?;
            return Ok(key);
        }
    }
    Err(Error::Search(Search::Pair))
}

/// A random prime of exactly `bits` bits, more than 32, with its top two bits set.
pub(super) fn random_prime(
    rng: &mut impl CryptoRng,
    bits: usize,
    table: &TrialDivision,
) -> Result<crate::bignum::SecretInt, Error> {
    // A smaller number can be a prime of the table, which would refuse it.
    assert!(bits > 32, "random_prime: more than 32 bits");
    for _ in 0..WINDOWS {
        // The start is the prime less a small number, and its residues determine
        // it. Both are wiped when the window ends, however it does.
        let start = window_start(rng, bits).map_err(Error::Entropy)?;
        let residues = Zeroizing::new(table.residues(&start));
        for delta in (0..WINDOW).step_by(2) {
            if !table.passes(&residues, delta) {
                continue;
            }
            let Some(candidate) = offset(&start, delta, bits) else {
                break;
            };
            if miller_rabin(&candidate, rng, ROUNDS).map_err(|error| match error {
                DrawError::Source(cause) => Error::Entropy(cause),
                DrawError::Exhausted => Error::Search(Search::Witness),
            })? {
                return Ok(candidate.into_secret());
            }
        }
    }
    Err(Error::Search(Search::Prime))
}

/// A random odd number of exactly `bits` bits, with the second highest set too.
fn window_start(rng: &mut impl CryptoRng, bits: usize) -> Result<Zeroizing<Vec<u64>>, RngError> {
    let mut limbs = Zeroizing::new(alloc::vec![0u64; bits.div_ceil(64)]);
    for limb in limbs.iter_mut() {
        let mut bytes = Zeroizing::new([0u8; 8]);
        rng.try_fill_bytes(&mut bytes[..])?;
        *limb = u64::from_le_bytes(*bytes);
    }
    if !bits.is_multiple_of(64) {
        limbs[bits / 64] &= (1 << (bits % 64)) - 1;
    }
    for bit in [bits - 1, bits - 2] {
        limbs[bit / 64] |= 1 << (bit % 64);
    }
    limbs[0] |= 1;
    Ok(limbs)
}

/// `start + delta`, or `None` if that has more than `bits` bits. It can overflow
/// out of the limbs, or into the bits of the last one that are not in use. That it
/// did is public: the window is given up.
fn offset(start: &[u64], delta: u64, bits: usize) -> Option<BoxedUint> {
    let (candidate, carry) = BoxedUint::from_slice(start).add_limb(delta);
    let beyond = candidate.shr_bits(bits);
    let fits = Choice::from_bit(u8::from(carry == 0)) & beyond.ct_is_zero();
    fits.declassify().then_some(candidate)
}

#[cfg(test)]
mod tests {
    /// OpenSSL tests the primes and every component of the keys we generate, the CRT
    /// values included, which our own reader computes anew.
    #[test]
    fn openssl_accepts_generated_rsa_keys() {
        let openssl = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl);
        use std::{fs, string::String};
        let scratch = straumr_test_support::Scratch::new("rsa-keygen");
        for bits in [2048, 2049, 3072] {
            let key = RsaPrivateKey::try_generate(
                bits,
                &mut crate::test_util::drbg(&bits.to_le_bytes(), b"pki"),
            )
            .unwrap();
            assert_eq!(key.public_key().modulus_bits(), bits);
            let Some(openssl) = &openssl else {
                continue;
            };
            fs::write(scratch.path().join("key.pem"), key.to_pkcs8_pem()).unwrap();
            let output = openssl
                .command()
                .current_dir(scratch.path())
                .args(["rsa", "-in", "key.pem", "-check", "-noout"])
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && said.contains("RSA key ok"),
                "{bits}: {said}{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    use super::*;
    use crate::bignum::prime::is_prime;
    use crate::hash::Sha256;
    use crate::test_util::FixtureDrbg;
    use straumr_base::entropy::OsRng;

    #[test]
    fn sieve_matches_trial_division_at_window_end() {
        // Visit the last 200 even offsets, including the final candidate.
        let tail = (0..WINDOW)
            .rev()
            .filter(|delta| delta.is_multiple_of(2))
            .take(200);
        crate::bignum::prime::check_sieve_offsets(&tail);
    }

    /// Gives `good` draws of a DRBG and then does what `then` says.
    struct Source {
        drbg: FixtureDrbg<Sha256>,
        good: usize,
        then: Then,
        /// The length of every draw that was asked for.
        asked: Vec<usize>,
    }
    enum Then {
        Fail,
        Repeat(u8),
    }
    impl Source {
        fn new(good: usize, then: Then) -> Self {
            let drbg = crate::test_util::drbg(b"rsa-keygen-source", b"nonce");
            Self {
                drbg,
                good,
                then,
                asked: Vec::new(),
            }
        }
    }
    impl crate::rng::RngCore for Source {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.asked.push(dest.len());
            if self.good > 0 {
                self.good -= 1;
                return self.drbg.try_fill_bytes(dest);
            }
            match self.then {
                Then::Fail => Err(RngError::Entropy(
                    straumr_base::entropy::EntropyError::Unavailable,
                )),
                Then::Repeat(byte) => {
                    dest.fill(byte);
                    Ok(())
                }
            }
        }
    }
    impl CryptoRng for Source {}

    #[test]
    fn a_generated_key_signs_and_reads_back() {
        let key = RsaPrivateKey::try_generate(2048, &mut OsRng).unwrap();
        assert_eq!(key.modulus().bit_len(), 2048);
        assert_eq!(key.exponent(), &BoxedUint::from_u64(65537));
        let (p, q) = key.first_pair();
        for prime in [p.arithmetic(), q.arithmetic()] {
            assert_eq!(prime.bit_len(), 1024);
            assert!(is_prime(prime, &mut OsRng, 8));
        }
        let back = crate::keys::PrivateKeyReadOptions::new()
            .read_der_as::<RsaPrivateKey>(&key.to_pkcs8_der())
            .unwrap();
        let signature = back.sign_pkcs1v15::<Sha256>(b"m").unwrap();
        key.public_key()
            .verify_pkcs1v15::<Sha256>(b"m", crate::signature::Signature(&signature))
            .unwrap();
    }

    #[test]
    fn other_sizes_are_refused_before_anything_is_drawn() {
        for bits in [0, 1024, 2047, 8193, u32::MAX] {
            let mut source = Source::new(0, Then::Fail);
            assert_eq!(
                RsaPrivateKey::try_generate(bits, &mut source).err(),
                Some(Error::ModulusBits {
                    bits,
                    allowed: ModulusSizes::GENERATION
                })
            );
            assert!(source.asked.is_empty());
        }
    }

    /// Wherever the source fails, in the draw of a start (16 limbs), among the
    /// Miller-Rabin bases or later, that is the error.
    #[test]
    fn a_failing_source_is_reported() {
        let expected = Some(Error::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable,
        )));
        for good in [0, 1, 15, 16, 40, 100] {
            let mut source = Source::new(good, Then::Fail);
            let key = RsaPrivateKey::try_generate(2048, &mut source);
            assert_eq!(key.err(), expected, "after {good}");
        }
    }

    /// The last thing drawn is the blinding of the private operation that checks the
    /// key. Without it there is no key.
    #[test]
    fn a_key_is_checked_before_it_is_handed_out() {
        let mut whole = Source::new(usize::MAX, Then::Fail);
        RsaPrivateKey::try_generate(2048, &mut whole).unwrap();
        assert_eq!(whole.asked.last(), Some(&16));
        let mut short = Source::new(whole.asked.len() - 1, Then::Fail);
        let key = RsaPrivateKey::try_generate(2048, &mut short);
        assert_eq!(
            key.err(),
            Some(Error::Entropy(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable
            )))
        );
        assert_eq!(short.asked, whole.asked);
    }

    /// A source that gives the same bytes for ever ends in an error: two equal
    /// primes, bases outside the range, or a window that cannot advance.
    #[test]
    fn a_stuck_source_gives_no_key() {
        for byte in [0, 0x5a, 0xff] {
            let mut source = Source::new(0, Then::Repeat(byte));
            let key = generate(
                512,
                &BoxedUint::from_u64(65537),
                &mut source,
                ModulusSizes::SUPPORTED,
            );
            let stage = match byte {
                0 => Search::Witness,
                0x5a => Search::Pair,
                // An all-ones window cannot advance without overflowing.
                _ => Search::Prime,
            };
            assert_eq!(key.err(), Some(Error::Search(stage)), "{byte:#x}");
        }
    }

    #[test]
    fn a_key_whose_crt_path_is_wrong_is_not_handed_out() {
        use crate::telemetry::Event;
        use straumr_test_support::observed;

        let mut key = crate::test_util::rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"keygen check", b"nonce");
        let (result, events) = observed(|| check(&key, &mut rng));
        result.unwrap();
        assert!(events.is_empty());
        key.crt.p.power.corrupt(BoxedUint::from_u64(0x1337));
        let (result, events) = observed(|| check(&key, &mut rng));
        assert_eq!(result, Err(crate::rsa::SignError::SelfCheck));
        assert_eq!(events, [Event::RsaFault { recovered: false }]);
    }

    #[test]
    fn primes_have_the_size_asked_for() {
        let mut rng = crate::test_util::drbg(b"prime-test-seed", b"nonce");
        let table = TrialDivision::new();
        for bits in [33, 63, 64, 65, 96, 128, 129, 512] {
            let prime = random_prime(&mut rng, bits, &table).unwrap().declassify();
            assert_eq!(prime.bit_len(), bits);
            assert_eq!(prime.shr_bits(bits - 2), BoxedUint::from_u64(3));
            assert!(is_prime(&prime, &mut rng, 40), "composite at {bits}");
        }
    }

    /// The window ends at the last number with the right size, both where the last
    /// limb is full and where it is not, and a carry goes through all of them.
    #[test]
    fn a_window_does_not_leave_the_size() {
        for (bits, top) in [(128, u64::MAX), (100, (1 << 36) - 1)] {
            let last = [u64::MAX - 4, top];
            let end = offset(&last, 4, bits).unwrap();
            assert_eq!(end.as_limbs(), [u64::MAX, top]);
            assert!(offset(&last, 6, bits).is_none(), "{bits}");
        }
        let carried = offset(&[u64::MAX, u64::MAX, 7], 2, 192).unwrap();
        assert_eq!(carried.as_limbs(), [1, 0, 8]);
    }

    #[test]
    #[should_panic(expected = "more than 32 bits")]
    fn tiny_primes_are_not_searched_for() {
        drop(random_prime(&mut OsRng, 32, &TrialDivision::new()));
    }
}
