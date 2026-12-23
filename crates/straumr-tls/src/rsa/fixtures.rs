//! Test keys, raw primitive checks and generation.
use super::key::{
    public_exponent_shape, validate_crt_consistency, validate_private_components,
    validate_private_exponent, validate_public_params,
};
use super::private_op::raw_private_checked_boxed;
use super::{BoxedRsaPrivateKey, Error, RsaPolicy, emsa};
use crate::bignum::BoxedUint;
use crate::ct::ConstantTimeEq;
use crate::rng::{CryptoRng, RngCore};
use alloc::{vec, vec::Vec};

/// Smallest modulus [`try_generate`] produces and [`from_crt_components`] accepts:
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

/// Builds a two-prime private key from all eight RFC 8017 §3.2
/// `RSAPrivateKey` components - `n`, `e`, `d`, `p`, `q`,
/// `dP = d mod (p − 1)`, `dQ = d mod (q − 1)` and `qInv = q⁻¹ mod p`
/// (OpenSSL's `n`, `e`, `d`, `p`, `q`, `dmp1`, `dmq1`, `iqmp`) -
/// checking that they form one consistent key, then building it with
/// [`from_components_with_primes`](BoxedRsaPrivateKey::from_components_with_primes).
///
/// Unlike the other component constructors this **validates**, with the
/// same checks as the PKCS#1 / PKCS#8 parsers (which ignore a blob's
/// CRT values and recompute them) plus a comparison of the supplied CRT
/// values against the recomputed ones:
/// * `n` of 256 to 16384 bits (the keygen floor - lower than the
///   1024-bit parse floor - so any key [`try_generate`]
///   makes can be rebuilt here);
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
pub(super) fn from_crt_components(
    n: BoxedUint,
    e: BoxedUint,
    d: BoxedUint,
    p: BoxedUint,
    q: BoxedUint,
    dp: BoxedUint,
    dq: BoxedUint,
    qinv: BoxedUint,
) -> Result<BoxedRsaPrivateKey, Error> {
    validate_public_params(&n, &e, &RsaPolicy::LEGACY)?;
    validate_private_exponent(&n, &d)?;
    validate_private_components(&n, &[&p, &q])?;
    validate_crt_consistency(&e, &d, &[&p, &q])?;
    let key = BoxedRsaPrivateKey::from_components_with_primes(n, e, d, p, q);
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

/// The number of prime factors the key carries: `2` for a two-prime key
/// (including one imported without its primes), `u ≥ 3` for a
/// multi-prime key (RFC 8017 §3.2).
pub(super) fn num_primes(key: &BoxedRsaPrivateKey) -> usize {
    2 + key.other_primes.len()
}

/// The CRT parameters `(dP, dQ, qInv)` of RFC 8017 §3.2 -
/// `d mod (p − 1)`, `d mod (q − 1)` and `q⁻¹ mod p` (OpenSSL's `dmp1`,
/// `dmq1`, `iqmp`) - as the private operation uses them. `None` for a
/// key without (usable) primes: one built with
/// [`from_components`](BoxedRsaPrivateKey::from_components), or whose primes are
/// degenerate (even, below 3 bits, or equal). A multi-prime key's
/// per-prime `(dᵢ, tᵢ)` are not included.
///
/// These are as secret as `d`, `p` and `q`.
pub(super) fn crt_params(key: &BoxedRsaPrivateKey) -> Option<(&BoxedUint, &BoxedUint, &BoxedUint)> {
    key.crt.as_deref().map(|c| (&c.dp, &c.dq, &c.qinv))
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
/// runs: with the primes known, Coron base blinding (`c · r^e`, the
/// blinder derived as described in the [type docs](BoxedRsaPrivateKey), so no RNG is
/// needed) over the CRT, with the result fault-checked by re-applying
/// the public exponent (`m^e ≡ c mod n`) and recomputed on the
/// full-width path if that fails. A key built with
/// [`from_components`](BoxedRsaPrivateKey::from_components) (no primes) runs the
/// unblinded constant-time ladder with the same public result check.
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
