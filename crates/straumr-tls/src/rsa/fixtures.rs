//! Test keys, raw primitive checks and non-profile PSS parameters.
use super::key::{
    public_exponent_shape, validate_crt_consistency, validate_private_components,
    validate_private_exponent, validate_public_params,
};
use super::private_op::raw_private_checked_boxed;
use super::{BoxedRsaPrivateKey, BoxedRsaPublicKey, Error, PssShake, RsaPolicy, emsa};
use crate::bignum::BoxedUint;
use crate::ct::ConstantTimeEq;
use crate::hash::Digest;
use crate::rng::{CryptoRng, RngCore};
use alloc::{vec, vec::Vec};

/// Smallest modulus [`BoxedRsaPrivateKey::generate`] /
/// [`try_generate`] produce and
/// [`from_crt_components`] accepts:
/// [`RsaPolicy::LEGACY`]'s floor, so every generated key reads back under it.
///
/// Far below anything secure - a 256-bit modulus factors in minutes - and
/// below the default parse floor; it exists for interop with
/// stacks that still create toy keys (PHP's `openssl_pkey_new` allows 384
/// bits, OpenSSL's `genrsa` historically 512). 256 is the smallest size at
/// which everything the key is built from still holds with margin: both
/// primes are ≥ 128 bits, so far above the trial-division table and the
/// usual exponents (`e = 65537` is 17 bits, so `gcd(e, p − 1) = 1` redraws
/// stay rare), the Miller-Rabin floor for 128-bit candidates is 24 rounds,
/// `k ≥ 32` octets leaves room for PKCS#1 v1.5 encryption padding
/// (`k ≥ 11`), and the "`e` below `n`" invariant the public-exponent check
/// enforces is still satisfiable (keygen requires `e < 2^(bits − 1) ≤ n`).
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

pub(crate) fn verify_pss_any_salt<D: Digest, M: Digest>(
    key: &BoxedRsaPublicKey,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let (mut em, mut db) = (vec![0u8; key.k], vec![0u8; key.k]);
    emsa::verify_pss_any_salt::<D, M, _>(key, msg, sig, &mut em, &mut db)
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
///   1024-bit parse floor - so any key [`generate`](BoxedRsaPrivateKey::generate)
///   makes can be rebuilt here);
/// * `e` odd, `3 ≤ e < n`, `e < 2^256`; `1 ≤ d < n`;
/// * `p`, `q` odd, `> 1`, distinct, and `p · q = n`;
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
/// * [`Error::InvalidLength`] - `n` outside 256..=16384 bits.
/// * [`Error::InvalidKey`] - any other inconsistency.
#[allow(clippy::too_many_arguments)] // the eight RFC 8017 components
#[expect(
    clippy::needless_pass_by_value,
    reason = "The public constructor takes ownership of the supplied private key components"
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
/// unblinded constant-time ladder and has no CRT result to check.
///
/// Unpadded RSA is malleable and deterministic, and decrypting
/// attacker-chosen inputs turns this key into a signing oracle - use it
/// only to implement a padding scheme or interoperate with one.
///
/// # Errors
/// * [`Error::InvalidLength`] - `input` is longer than `k` octets.
/// * [`Error::MessageTooLong`] - the value is `≥ n` (RFC 8017
///   "ciphertext / message representative out of range").
/// * [`Error::InvalidKey`] - the result failed the fault check on both
///   the CRT and the full-width path (a persistent fault, or a key whose
///   `e`, `d` and primes are not consistent); nothing is released.
pub(super) fn raw_private(key: &BoxedRsaPrivateKey, input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = raw_input_be(key.k, &key.n, input)?;
    let c = BoxedUint::from_be_bytes(&buf);
    // `buf` held the input, which can be secret (a raw "private
    // encryption" of a message); `c` wipes itself on drop.
    crate::zeroize::Zeroize::zeroize(&mut buf[..]);
    let salt = crate::rsa::private_op::ambient_salt();
    let m = raw_private_checked_boxed(key, &c, &salt).ok_or(Error::InvalidKey)?;
    Ok(m.to_be_bytes(key.k))
}

/// PEM-wrapped variant of [`BoxedRsaPrivateKey::from_pkcs8_der_encrypted`].
pub(super) fn from_pkcs8_pem_encrypted(
    pem: &str,
    password: &[u8],
) -> Result<BoxedRsaPrivateKey, crate::der::Error> {
    let inner = crate::zeroize::Zeroizing::new(
        crate::kdf::pbes2::decrypt_pem(pem, password).map_err(|_| crate::der::Error::Malformed)?,
    );
    BoxedRsaPrivateKey::from_pkcs8_der(&inner)
}

impl BoxedRsaPrivateKey {
    /// Generates a runtime-sized RSA key pair with a `bits`-bit modulus and
    /// public exponent `e` (commonly 65537). The primes are `⌈bits/2⌉` and
    /// `⌊bits/2⌋` bits (equal for an even `bits`), each with its top two bits
    /// set, so `n` has exactly `bits` bits for odd sizes too. `rounds` is the
    /// Miller-Rabin count per candidate; it is clamped *up* to a
    /// size-appropriate floor (FIPS 186-5 Table B.1; see
    /// `prime::min_mr_rounds`), so passing 0 cannot yield a composite factor.
    ///
    /// Sizes below 2048 bits are insecure and supported for legacy interop
    /// only. [`try_generate`] is the fallible form, and
    /// also caps `bits` at the size the parsers accept back.
    ///
    /// # Panics
    /// Panics on parameters that can never yield a usable key rather than
    /// looping forever or producing a broken one:
    /// * `bits < 256` - see `MIN_RSA_KEYGEN_BITS` for why that floor;
    /// * `e < 3`, `e` even, `e ≥ 2^256` or `e ≥ 2^(bits − 1)` - an even `e`
    ///   is never coprime to `φ(n)` (the loop would spin forever), `e = 1`
    ///   makes `d = 1` (encryption is the identity), FIPS 186-5 §A.1.1
    ///   bounds `e` below `2^256`, and `e` must stay below `n`.
    ///
    /// # Side channels
    /// Key generation is shaped independently of the secret material it
    /// produces: `d = e⁻¹ mod φ(n)` comes from the fixed-trip-count
    /// [`inv_mod_ct_boxed`](crate::bignum::test_support::ct_inverse::inv_mod_ct_boxed), and the
    /// primality test of the candidate that becomes `p` or `q` uses no
    /// division instruction and a fixed number of squarings per Miller-Rabin
    /// round. What remains observable is public by nature: how many
    /// candidates were rejected, and whether the `|p − q|` / coprimality
    /// checks forced a redraw. Still generate keys somewhere an attacker
    /// cannot take power measurements. Every *use* of the key stays on the
    /// constant-time ladders; `qInv` for the PKCS#1 export comes from the
    /// constant-time CRT precomputation.
    ///
    /// `rng` must be a cryptographically secure CSPRNG (see [`CryptoRng`]).
    pub(crate) fn generate<R: RngCore + CryptoRng>(
        bits: usize,
        e: BoxedUint,
        rng: &mut R,
        rounds: usize,
    ) -> Self {
        assert!(
            bits >= MIN_RSA_KEYGEN_BITS,
            "RsaPrivateKey::generate: bits must be >= {MIN_RSA_KEYGEN_BITS} (got {bits})"
        );
        assert!(
            keygen_exponent_ok(bits, &e),
            "RsaPrivateKey::generate: e must be odd, >= 3, < 2^256 and < 2^(bits - 1)"
        );
        generate_unchecked(bits, e, rng, rounds)
    }

    /// Signs `msg` with RSA-PSS using an explicit salt length (in octets).
    /// `salt_len == 0` is permitted; the maximum is bounded by the modulus
    /// size (`Error::MessageTooLong` otherwise).
    pub(crate) fn sign_pss_with_salt_len<D: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.sign_pss_with_salt_len_mgf::<D, D, R>(msg, salt_len, rng)
    }

    /// [`sign_pss_with_salt_len`](Self::sign_pss_with_salt_len) with a
    /// distinct MGF1 hash `M` (RFC 8017 §8.1 allows it to differ from the
    /// message hash `D`). The common case is `M == D`, which is
    /// [`sign_pss_with_salt_len`](Self::sign_pss_with_salt_len).
    pub(crate) fn sign_pss_with_salt_len_mgf<D: Digest, M: Digest, R: RngCore>(
        &self,
        msg: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        emsa::sign_pss_with_salt_len::<D, M, _, R>(self, msg, salt_len, rng, &mut out)?;
        Ok(out)
    }

    /// Signs `msg` with RSASSA-PSS-SHAKE (RFC 8702): `X` (SHAKE128 or
    /// SHAKE256) is the hash and the mask generation function, the salt is
    /// `X::OUTPUT_LEN` octets (the RFC 8702 §3.1 profile).
    pub(crate) fn sign_pss_shake<X: PssShake, R: RngCore>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.k];
        emsa::sign_pss_shake::<X, _, R>(self, msg, X::OUTPUT_LEN, rng, &mut out)?;
        Ok(out)
    }
}

/// Fallible [`generate`](BoxedRsaPrivateKey::generate): any `bits` in
/// `256..=16384` (odd sizes included), returning an error instead of
/// panicking on out-of-range parameters.
///
/// # Errors
/// * [`Error::InvalidLength`] - `bits` below 256 or above 16384 (the
///   largest modulus the parsers accept back).
/// * [`Error::InvalidKey`] - `e < 3`, `e` even, `e ≥ 2^256`, or
///   `e ≥ 2^(bits − 1)`.
pub(super) fn try_generate<R: RngCore + CryptoRng>(
    bits: usize,
    e: BoxedUint,
    rng: &mut R,
    rounds: usize,
) -> Result<BoxedRsaPrivateKey, Error> {
    if !(MIN_RSA_KEYGEN_BITS..=RsaPolicy::LEGACY.max_bits).contains(&bits) {
        return Err(Error::InvalidLength);
    }
    if !keygen_exponent_ok(bits, &e) {
        return Err(Error::InvalidKey);
    }
    Ok(generate_unchecked(bits, e, rng, rounds))
}

/// The key-generation loop proper, for parameters [`generate`] /
/// [`try_generate`] have already checked.
///
/// [`generate`]: BoxedRsaPrivateKey::generate
fn generate_unchecked<R: RngCore + CryptoRng>(
    bits: usize,
    e: BoxedUint,
    rng: &mut R,
    rounds: usize,
) -> BoxedRsaPrivateKey {
    use crate::bignum::test_support::ct_inverse::inv_mod_ct_boxed;
    let one = BoxedUint::from_u64(1);
    // An odd size splits as ⌈bits/2⌉ + ⌊bits/2⌋. With the top two bits of
    // each prime forced, p·q ≥ (3/4)·2^p_bits · (3/4)·2^q_bits
    // = (9/16)·2^bits ≥ 2^(bits−1), so `n` still has exactly `bits` bits.
    // For an even size both are `bits/2`: the FIPS 186-5 construction,
    // drawing exactly as before.
    let p_bits = bits.div_ceil(2);
    let q_bits = bits / 2;
    loop {
        let p = super::prime::random_prime_boxed(rng, p_bits, rounds);
        let q = super::prime::random_prime_boxed(rng, q_bits, rounds);
        // Redraw decisions are public (only their count is observable).
        if p.ct_eq(&q).declassify() {
            continue;
        }
        // FIPS 186-5 B.3.1: redraw if |p − q| < 2^(bits/2 − 100), which would
        // expose the modulus to Fermat factorization. `|p − q| < 2^k` iff its
        // bit length is ≤ k, so compare bit lengths without materializing the
        // power. `saturating_sub` keeps the bound total for sub-200-bit toy
        // sizes (where the threshold collapses to 0 and the check is a no-op
        // since `p ≠ q`). For an odd size `⌊bits/2⌋` is the bound; there
        // `p` is a bit longer than `q` with both top bits set, so
        // `p − q > 2^(q_bits − 1)` and the check always passes.
        //
        // Both differences are computed and one is selected, so which
        // prime is larger never steers a branch or a load, and the bound
        // is tested as `|p − q| >> k == 0` rather than by scanning the
        // secret difference for its length.
        let p_lt_q = crate::ct::Choice::from(p.lt(&q) as u8);
        let diff = BoxedUint::conditional_select(&q.sub(&p), &p.sub(&q), p_lt_q);
        if diff
            .shr_bits(q_bits.saturating_sub(100))
            .ct_is_zero()
            .declassify()
        {
            continue;
        }
        let n = p.mul(&q);
        // `n` is the public modulus.
        crate::ct::declassify_val(n.as_limbs());
        let phi = p.sub(&one).mul(&q.sub(&one));
        // d = e^-1 mod φ(n), computed without a data-dependent trip
        // count (`inv_mod_ct_boxed`); retry if e is not coprime to φ -
        // that outcome is public by nature.
        if let Some(d) = inv_mod_ct_boxed(&e, &phi).into_public_option() {
            return BoxedRsaPrivateKey::from_components_with_primes(n, e, d, p, q);
        }
    }
}
