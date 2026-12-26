//! Test keys, raw primitive checks and generation.
use super::key::public_exponent_shape;
use super::private_op::raw_private_checked_boxed;
use super::{BoxedRsaPrivateKey, Error, RsaPolicy, emsa};
use crate::bignum::BoxedUint;
use crate::bignum::prime::TrialDivision;
use crate::bignum::test_support::inverse_oracle::inv_mod_boxed;
use crate::rng::{CryptoRng, RngCore};
use alloc::{vec, vec::Vec};

/// Smallest modulus [`try_generate`] produces and [`BoxedRsaPrivateKey::from_crt_components`] accepts:
/// [`RsaPolicy::LEGACY`]'s floor, so every generated key reads back under it.
/// Both primes have 128 bits or more, far above the trial-division table.
pub(super) const MIN_RSA_KEYGEN_BITS: usize = RsaPolicy::LEGACY.min_bits;

/// Whether `e` is a public exponent key generation can use for a `bits`-bit
/// modulus: odd, `≥ 3`, below `2^256` (FIPS 186-5 §A.1.1), and below
/// `2^(bits − 1)` - the generated `n` is at least that, so `e < n` holds and
/// the key passes `validate_public_exponent` (only binding for sizes
/// under 257 bits).
fn keygen_exponent_ok(bits: usize, e: &BoxedUint) -> bool {
    public_exponent_shape(e, &RsaPolicy::DEFAULT) && e.bit_len() < bits
}

/// Left-pads a raw-primitive `input` to the modulus width `k` and checks it
/// is a representative `< n` (RFC 8017 §5.1.1 / §5.1.2 step 1). The input
/// may be secret (the message of a raw private-key "encryption"), so the
/// range check is the constant-time byte compare and a rejected buffer is
/// wiped; only the verdict is branched on.
pub(super) fn raw_input_be(k: usize, n: &BoxedUint, input: &[u8]) -> Result<Vec<u8>, Error> {
    if input.len() > k {
        return Err(Error::InvalidLength);
    }
    let mut buf = vec![0u8; k];
    buf[k - input.len()..].copy_from_slice(input);
    if !emsa::ct_lt_be(&buf, &n.to_be_bytes(k)) {
        crate::zeroize::Zeroize::zeroize(&mut buf[..]);
        return Err(Error::MessageTooLong);
    }
    Ok(buf)
}

/// The CRT parameters `(dP, dQ, qInv)` of RFC 8017 §3.2 -
/// `d mod (p − 1)`, `d mod (q − 1)` and `q⁻¹ mod p` (OpenSSL's `dmp1`,
/// `dmq1`, `iqmp`) - as the private operation uses them. A multi-prime key's
/// per-prime `(dᵢ, tᵢ)` are not included.
pub(super) fn crt_params(key: &BoxedRsaPrivateKey) -> (&BoxedUint, &BoxedUint, &BoxedUint) {
    (&key.crt.dp, &key.crt.dq, &key.crt.qinv)
}

/// The modulus of `key` and its factors with the exponents `e = d = 1`. The private
/// parts are consistent, and no parser and no policy takes the public exponent.
pub(crate) fn with_exponent_one(key: &BoxedRsaPrivateKey) -> BoxedRsaPrivateKey {
    let one = BoxedUint::from_u64(1);
    let (p, q) = (key.p.clone(), key.q.clone());
    BoxedRsaPrivateKey::from_factors(key.public.n.clone(), one.clone(), one, p, q, Vec::new())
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

/// Draws three 384-bit primes from a seeded DRBG (a 1152-bit modulus,
/// above the default parse floor so the DER parsers accept it) and
/// derives `d`.
pub(super) fn three_prime_components(seed: &[u8]) -> ThreePrime {
    let mut rng = crate::test_util::drbg(seed, b"three-prime");
    let e = BoxedUint::from_u64(65537);
    let one = BoxedUint::from_u64(1);
    let table = TrialDivision::new();
    let mut draw = || super::keygen::random_prime(&mut rng, 384, &table).unwrap();
    loop {
        let p = draw();
        let q = draw();
        let r = draw();
        let n = p.mul(&q).mul(&r);
        let phi = p.sub(&one).mul(&q.sub(&one)).mul(&r.sub(&one));
        if let Some(d) = inv_mod_boxed(&e, &phi) {
            return ThreePrime { n, e, d, p, q, r };
        }
    }
}

impl ThreePrime {
    pub(super) fn key(&self) -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::from_factors(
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

pub(super) fn three_prime_key(seed: &[u8]) -> BoxedRsaPrivateKey {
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
/// blinder derived as described in the [type docs](BoxedRsaPrivateKey), so no RNG is
/// needed) over the CRT, with the result fault-checked by re-applying
/// the public exponent (`m^e ≡ c mod n`) and recomputed on the
/// full-width path if that fails.
///
/// Unpadded RSA is malleable and deterministic, and decrypting
/// attacker-chosen inputs turns this key into a signing oracle - use it
/// only to implement a padding scheme or interoperate with one.
///
/// # Errors
/// * [`Error::InvalidLength`] - `input` is longer than `k` octets.
/// * [`Error::MessageTooLong`] - the value is `≥ n` (RFC 8017
///   "ciphertext / message representative out of range").
/// * [`Error::InvalidKey`] - the full-width result failed verification (a persistent fault, or a key whose
///   `e`, `d` and primes are not consistent); nothing is released.
pub(super) fn raw_private(key: &BoxedRsaPrivateKey, input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = raw_input_be(key.public.k, &key.public.n, input)?;
    let c = BoxedUint::from_be_bytes(&buf);
    // `buf` held the input, which can be secret (a raw "private
    // encryption" of a message); `c` wipes itself on drop.
    crate::zeroize::Zeroize::zeroize(&mut buf[..]);
    let salt = crate::rsa::private_op::ambient_salt();
    let m = raw_private_checked_boxed(key, &c, &salt)?;
    Ok(m.to_be_bytes(key.public.k))
}

/// PEM-wrapped variant of [`BoxedRsaPrivateKey::from_pkcs8_der_encrypted`].
pub(super) fn from_pkcs8_pem_encrypted(
    pem: &str,
    password: &[u8],
) -> Result<BoxedRsaPrivateKey, Error> {
    let inner = crate::der::pkcs8::pbes2::decrypt_pem(pem, password)
        .map_err(|_| crate::der::Error::Malformed)?;
    BoxedRsaPrivateKey::from_pkcs8_der(&inner)
}

/// A test key with a modulus of 256 to 16384 bits and any public exponent, where
/// [`BoxedRsaPrivateKey::try_generate`] makes only what is fit for use.
///
/// # Errors
/// * [`Error::InvalidLength`] - another size.
/// * [`Error::InvalidKey`] - `e < 3`, `e` even, `e ≥ 2^256`, or
///   `e ≥ 2^(bits − 1)`.
/// * [`Error::Entropy`] - as for a key for use.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the callers make the exponent on the spot"
)]
pub(crate) fn try_generate<R: RngCore + CryptoRng>(
    bits: usize,
    e: BoxedUint,
    rng: &mut R,
) -> Result<BoxedRsaPrivateKey, Error> {
    if !(MIN_RSA_KEYGEN_BITS..=RsaPolicy::LEGACY.max_bits).contains(&bits) {
        return Err(Error::InvalidLength);
    }
    if !keygen_exponent_ok(bits, &e) {
        return Err(Error::InvalidKey);
    }
    super::keygen::generate(bits, &e, rng)
}
