//! Test keys, raw primitive checks and generation.
use super::key::public_exponent_shape;
use super::private_op::{Blinder, crt_for_test, raw_private_checked};
use super::{Error, RsaPolicy, RsaPrivateKey};
use crate::bignum::BoxedUint;
use crate::bignum::prime::TrialDivision;
use crate::bignum::test_support::inverse_oracle::inv_mod_boxed;
use crate::ct::ConstantTimeLess;
use crate::rng::CryptoRng;
use alloc::{vec, vec::Vec};
use core::sync::atomic::Ordering;
use straumr_diagnostics::Event;
use straumr_test_support::observed;

/// Smallest modulus [`generate_fixture`] produces and [`RsaPrivateKey::from_crt_components`] accepts under the legacy policy:
/// [`RsaPolicy::LEGACY`]'s floor, so every generated key reads back under it.
/// Both primes have 128 bits or more, far above the trial-division table.
pub(super) const MIN_RSA_KEYGEN_BITS: usize = RsaPolicy::LEGACY.min_bits;

/// Whether `e` is a public exponent key generation can use for a `bits`-bit
/// modulus: odd, `≥ 3`, below `2^256` (FIPS 186-5 §A.1.1), and below
/// `2^(bits − 1)` - the generated `n` is at least that, so `e < n` holds and
/// the key passes `validate_public_exponent` (only binding for sizes
/// under 257 bits).
fn keygen_exponent_ok(bits: usize, e: &BoxedUint) -> bool {
    public_exponent_shape(e)
        && e.bit_len() <= RsaPolicy::DEFAULT.max_exponent_bits
        && e.bit_len() < bits
}

/// The integer of a raw-primitive `input` of at most `k` octets, checked to be a
/// representative `< n` (RFC 8017 §5.1.1 / §5.1.2 step 1).
pub(super) fn raw_input(k: usize, n: &BoxedUint, input: &[u8]) -> Result<BoxedUint, Error> {
    if input.len() > k {
        return Err(Error::RawInputTooWide);
    }
    let value = BoxedUint::from_be_bytes(input);
    if !value.ct_lt(n).declassify() {
        return Err(Error::RawInputOutOfRange);
    }
    Ok(value)
}

/// The CRT parameters `(dP, dQ, qInv)` of RFC 8017 §3.2 -
/// `d mod (p − 1)`, `d mod (q − 1)` and `q⁻¹ mod p` (OpenSSL's `dmp1`,
/// `dmq1`, `iqmp`) - as the private operation uses them. A multi-prime key's
/// per-prime `(dᵢ, tᵢ)` are not included.
pub(super) fn crt_params(key: &RsaPrivateKey) -> (&BoxedUint, &BoxedUint, &BoxedUint) {
    (
        key.crt.p.power.exponent().arithmetic(),
        key.crt.q.power.exponent().arithmetic(),
        key.crt.qinv.integer(),
    )
}

/// The modulus of `key` and its factors with the exponents `e = d = 1`. The private
/// parts are consistent, and no parser and no policy takes the public exponent.
pub(crate) fn with_exponent_one(key: &RsaPrivateKey) -> RsaPrivateKey {
    let one = BoxedUint::from_u64(1);
    let (p, q) = (
        key.crt.p.value.arithmetic().clone(),
        key.crt.q.value.arithmetic().clone(),
    );
    RsaPrivateKey::test_key(
        key.public.modulus().clone(),
        one.clone(),
        one,
        p,
        q,
        Vec::new(),
    )
    .unwrap()
}

/// The components of a three-prime key: `n = p · q · r`, `e = 65537`,
/// `d = e⁻¹ mod φ(n)`.
pub(super) struct ThreePrime {
    pub(super) n: BoxedUint,
    pub(super) e: BoxedUint,
    pub(super) d: BoxedUint,
    pub(super) p: BoxedUint,
    pub(super) q: BoxedUint,
    pub(super) r: BoxedUint,
}

/// Primes with these numbers of bits from a seeded DRBG, their product, and
/// `d = e⁻¹ mod φ(n)` for `e = 65537`.
fn components<const N: usize>(
    seed: &[u8],
    bits: [usize; N],
) -> ([BoxedUint; N], BoxedUint, BoxedUint) {
    let mut rng = crate::test_util::drbg(seed, b"three-prime");
    let one = BoxedUint::from_u64(1);
    let table = TrialDivision::new();
    loop {
        let primes = bits.map(|bits| {
            super::keygen::random_prime(&mut rng, bits, &table)
                .unwrap()
                .declassify()
        });
        let phi = primes
            .iter()
            .fold(one.clone(), |phi, prime| phi.mul(&prime.sub(&one)));
        if let Some(d) = inv_mod_boxed(&BoxedUint::from_u64(65537), &phi) {
            let n = primes.iter().fold(one, |n, prime| n.mul(prime));
            return (primes, n, d);
        }
    }
}

/// Three 384-bit primes, whose product is above the default parse floor, so that the DER
/// parsers accept it.
pub(super) fn three_prime_components(seed: &[u8]) -> ThreePrime {
    let ([p, q, r], n, d) = components(seed, [384; 3]);
    let e = BoxedUint::from_u64(65537);
    ThreePrime { n, e, d, p, q, r }
}

/// A key with primes of these sizes, in this order.
pub(super) fn key_with_primes<const N: usize>(bits: [usize; N]) -> RsaPrivateKey {
    let (primes, n, d) = components(b"primes of these sizes", bits);
    let mut primes = primes.into_iter();
    let (p, q) = (primes.next().unwrap(), primes.next().unwrap());
    RsaPrivateKey::test_key(n, BoxedUint::from_u64(65537), d, p, q, primes.collect()).unwrap()
}

/// The CRT gives `c^d mod n`, which is returned. This looks at its own result:
/// [`raw_private_checked`] replaces a wrong one by that of the full-width path.
#[track_caller]
pub(super) fn assert_crt(key: &RsaPrivateKey, c: &BoxedUint) -> BoxedUint {
    let plain = key.public.mont.pow(c, &key.d);
    for salt in [[0; 16], [7; 16]].map(crate::Zeroizing::new) {
        let nonce = key.blinding.counter.fetch_add(1, Ordering::Relaxed);
        let pair = Blinder::draw(key, nonce, &salt, c).unwrap();
        assert!(crt_for_test(key, c, &pair) == plain, "c = {c:?}");
    }
    plain
}

/// Runs `work`, in which no private operation on this thread may go wrong on the CRT
/// path. The results do not show it, since the full-width path makes them good.
#[track_caller]
pub(super) fn without_a_fault<T>(work: impl FnOnce() -> T) -> T {
    let (outcome, told) = observed(work);
    let fault = told.iter().any(|e| matches!(e, Event::RsaFault { .. }));
    assert!(!fault, "the CRT went wrong");
    outcome
}

impl ThreePrime {
    pub(super) fn key(&self) -> RsaPrivateKey {
        RsaPrivateKey::test_key(
            self.n.clone(),
            self.e.clone(),
            self.d.clone(),
            self.p.clone(),
            self.q.clone(),
            vec![self.r.clone()],
        )
        .unwrap()
    }
}

pub(super) fn three_prime_key(seed: &[u8]) -> RsaPrivateKey {
    three_prime_components(seed).key()
}

/// The raw RSA private operation `c^d mod n` (RFC 8017 §5.1.2 RSADP /
/// §5.2.1 RSASP1) with no padding: the primitive behind OpenSSL's
/// `RSA_private_decrypt` / `RSA_private_encrypt` with `RSA_NO_PADDING`.
///
/// `input` is a big-endian integer of at most `k` octets (the modulus
/// length; shorter input is read as left-padded with zeros); the result
/// is always exactly `k` octets.
///
/// This is the same private operation every padded scheme on this key
/// runs: Coron base blinding (`c · r^e`, the
/// blinder derived as described in the [type docs](RsaPrivateKey), with a salt from
/// the system) over the CRT, with the result fault-checked by re-applying
/// the public exponent (`m^e ≡ c mod n`) and recomputed on the
/// full-width path if that fails.
///
/// Unpadded RSA is malleable and deterministic, and decrypting
/// attacker-chosen inputs turns this key into a signing oracle - use it
/// only to implement a padding scheme or interoperate with one.
///
/// # Errors
/// * [`Error::RawInputTooWide`] - `input` is longer than `k` octets.
/// * [`Error::RawInputOutOfRange`] - the value is `≥ n` (RFC 8017
///   "ciphertext / message representative out of range").
/// * [`Error::SelfCheck`] - the full-width result failed verification (a persistent fault, or a key whose
///   `e`, `d` and primes are not consistent); nothing is released.
/// * [`Error::Search`] - there is no blinder.
pub(super) fn raw_private(
    salt: &[u8; 16],
    key: &RsaPrivateKey,
    input: &[u8],
) -> Result<Vec<u8>, Error> {
    let c = raw_input(key.public.k, key.public.modulus(), input)?;
    let m = raw_private_checked(key, &c, &crate::Zeroizing::new(*salt))?;
    m.to_be_bytes(key.public.k).map_err(|_| Error::SelfCheck)
}

/// PEM-wrapped variant of [`RsaPrivateKey::from_pkcs8_der_encrypted`].
pub(super) fn from_pkcs8_pem_encrypted(pem: &str, password: &[u8]) -> Result<RsaPrivateKey, Error> {
    let inner = crate::keys::pbes2::decrypt_pem(pem, crate::keys::pbes2::Password(password))
        .map_err(Error::Decryption)?;
    RsaPrivateKey::from_pkcs8_der(&inner)
}

/// A test key with a modulus of 256 to 16384 bits and any public exponent, where
/// [`RsaPrivateKey::try_generate`] makes only what is fit for use.
///
/// # Errors
/// * [`Error::ModulusBits`] - another size.
/// * [`Error::InvalidKey`] - `e < 3`, `e` even, `e ≥ 2^256`, or
///   `e ≥ 2^(bits − 1)`.
/// * [`Error::Entropy`] - as for a key for use.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the callers make the exponent on the spot"
)]
pub(crate) fn generate_fixture<R: CryptoRng>(
    bits: usize,
    e: BoxedUint,
    rng: &mut R,
) -> Result<RsaPrivateKey, Error> {
    if !(MIN_RSA_KEYGEN_BITS..=RsaPolicy::LEGACY.max_bits).contains(&bits) {
        return Err(Error::ModulusBits {
            bits,
            policy: RsaPolicy::LEGACY,
        });
    }
    if !keygen_exponent_ok(bits, &e) {
        return Err(Error::InvalidKey);
    }
    super::keygen::generate(bits, &e, rng, &RsaPolicy::LEGACY)
}
