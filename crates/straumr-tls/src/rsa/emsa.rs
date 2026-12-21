//! Shared EMSA padding for RSA signatures and encryption (RFC 8017),
//! parameterized over the raw RSA primitive so both the const-generic
//! [`RsaPublicKey`](super::RsaPublicKey)/[`RsaPrivateKey`](super::RsaPrivateKey)
//! and the runtime-sized boxed keys reuse one implementation.
//!
//! # Allocation
//!
//! This module is allocator-free: every routine works in caller-supplied
//! buffers, so the const-generic keys can drive it from exact-size stack
//! scratch while the boxed keys hand it `Vec`s. There is exactly one
//! implementation of each constant-time check - the padding logic here is
//! Bleichenbacher/Manger-sensitive and must never be forked per backend.
//!
//! The buffers a caller must supply are all `k = key_size()` octets. Two
//! techniques keep it to that: `m'` in PSS is streamed into the digest rather
//! than assembled, and the mask generation function XORs its mask directly
//! into the destination ([`mgf1_xor`], [`PssHasher::mask_xor`]) rather than
//! materializing it.
//!
//! # PSS hash / MGF pairs
//!
//! EMSA-PSS is written once over [`PssHasher`], which bundles the message
//! hash with the mask generation function. Two instantiations exist: the
//! RFC 8017 form ([`Mgf1Scheme`]: a [`Digest`] `D` for the hash, MGF1 over a
//! possibly different digest `M`) and the RFC 8702 form ([`ShakeScheme`]:
//! SHAKE128 or SHAKE256 as the hash *and* - squeezed directly, no MGF1
//! counter - as the mask generation function).

use super::{Error, Pkcs1Digest};
use crate::ct::{ConstantTimeEq, ConstantTimeLess};
use crate::hash::{Digest, ExtendableOutput, Shake128, Shake256, XofReader};
use crate::rng::RngCore;
use core::marker::PhantomData;

/// The raw RSA public operation (`m^e mod n`) plus modulus metadata.
pub(crate) trait RawPublic {
    /// Modulus length in octets (`k`).
    fn key_size(&self) -> usize;
    /// Modulus bit length.
    fn modulus_bits(&self) -> usize;
    /// `m^e mod n` computed in place: `buf` is exactly `key_size()` octets and
    /// holds the big-endian base (`< n`) on entry, the big-endian result on
    /// exit. In-place so a whole operation needs one `k`-byte buffer rather
    /// than a separate input and output.
    fn raw_public_in_place(&self, buf: &mut [u8]);
}

/// Exposes the modulus `n` as a `k`-byte big-endian buffer so signature
/// verification can enforce RFC 8017 §5.2.2 RSAVP1 step 1 (`0 <= s < n`)
/// before applying the public op. Without this check, the Montgomery `pow`
/// implicitly reduces the base mod `n`, so `s + t·n` would verify identically
/// to `s` - a signature-malleability gap.
///
/// This is a separate trait from [`RawPublic`] so that the two public-key
/// backends (const-generic `RsaPublicKey` and runtime-sized
/// `BoxedRsaPublicKey`) each supply it from the module that owns their
/// modulus, without routing `n` through the raw primitive (which would also
/// affect the signing / encryption callers that legitimately operate on
/// values already reduced mod `n`).
pub(crate) trait PublicModulus {
    /// Writes the modulus `n` into `out` as exactly `key_size()` big-endian
    /// octets.
    fn modulus_be_into(&self, out: &mut [u8]);
}

/// Constant-time `a < b` for two equal-length big-endian byte slices.
///
/// Walks every byte; the running time depends only on the (public) length,
/// not on where the slices first differ. Used to reject signature
/// representatives `s >= n` (RFC 8017 §5.2.2 step 1) without an early-exit
/// that would leak the magnitude of `s` relative to `n`.
pub(crate) fn ct_lt_be(a: &[u8], b: &[u8]) -> bool {
    debug_assert_eq!(a.len(), b.len());
    // `lt` is set (low bit 1) once a strictly-smaller higher-order byte has
    // been seen, `gt` likewise for strictly-greater. Only the first differing
    // position (scanning MSB -> LSB) may flip a flag, since each update is
    // gated on neither flag being set yet; the final `lt` is therefore the
    // big-integer comparison. No data-dependent branches.
    let mut lt: u8 = 0;
    let mut gt: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let undecided = !(lt | gt);
        lt |= undecided & ct_lt_u8(x, y);
        gt |= undecided & ct_lt_u8(y, x);
    }
    (lt & 1) == 1
}

#[inline]
fn ct_lt_u8(a: u8, b: u8) -> u8 {
    0u8.wrapping_sub(a.ct_lt(&b).unwrap_u8())
}

/// The raw RSA private operation (`c^d mod n`) plus modulus metadata.
pub(crate) trait RawPrivate {
    /// Modulus length in octets (`k`).
    fn key_size(&self) -> usize;
    /// Modulus bit length.
    fn modulus_bits(&self) -> usize;
    /// `c^d mod n` computed in place, with the same buffer contract as
    /// [`RawPublic::raw_public_in_place`]. `salt` is this operation's
    /// blinding salt (see `rsa::blinding`).
    fn raw_private_in_place(&self, buf: &mut [u8], salt: &[u8; 16]);
}

// --------------------------------------------------------------------------
// PKCS#1 v1.5
// --------------------------------------------------------------------------

/// Signs into `out`, which must be exactly `key_size()` octets, blinding
/// the private operation with `salt`.
pub(crate) fn sign_pkcs1v15<D: Pkcs1Digest, K: RawPrivate>(
    key: &K,
    msg: &[u8],
    salt: &[u8; 16],
    out: &mut [u8],
) -> Result<(), Error> {
    if out.len() != key.key_size() {
        return Err(Error::InvalidLength);
    }
    encode_pkcs1v15::<D>(msg, out)?;
    key.raw_private_in_place(out, salt);
    Ok(())
}

/// Verification needs two `key_size()`-octet scratch buffers: one for the
/// recovered encoded message and one that holds first the modulus (for the
/// RSAVP1 range check) and then the expected encoding to compare against.
pub(crate) fn verify_pkcs1v15<D: Pkcs1Digest, K: RawPublic + PublicModulus>(
    key: &K,
    msg: &[u8],
    sig: &[u8],
    em: &mut [u8],
    expected: &mut [u8],
) -> Result<(), Error> {
    let k = key.key_size();
    if sig.len() != k || em.len() != k || expected.len() != k {
        return Err(Error::InvalidLength);
    }
    // RFC 8017 §5.2.2 RSAVP1 step 1: reject the signature representative unless
    // `0 <= s < n`. The Montgomery `pow` would otherwise reduce `s` mod `n`
    // implicitly, so `s + t·n` would verify identically to `s` (signature
    // malleability). `sig` is already exactly `k` bytes (length checked above)
    // and `n`'s buffer is `k` bytes, so the comparison is over equal widths.
    key.modulus_be_into(expected);
    if !ct_lt_be(sig, expected) {
        return Err(Error::Verification);
    }
    em.copy_from_slice(sig);
    key.raw_public_in_place(em);
    // `expected` has served its turn as the modulus buffer; reuse it for the
    // expected encoding rather than demanding a third buffer from the caller.
    encode_pkcs1v15::<D>(msg, expected)?;
    if bool::from(em.ct_eq(&*expected)) {
        Ok(())
    } else {
        Err(Error::Verification)
    }
}

/// EMSA-PKCS1-v1_5: `0x00 || 0x01 || PS(0xff...) || 0x00 || DigestInfo`.
fn encode_pkcs1v15<D: Pkcs1Digest>(msg: &[u8], em: &mut [u8]) -> Result<(), Error> {
    let k = em.len();
    let digest = D::digest(msg);
    let prefix = D::DIGEST_INFO_PREFIX;
    let t_len = prefix.len() + digest.as_ref().len();
    if t_len + 11 > k {
        return Err(Error::MessageTooLong);
    }
    let ps_len = k - t_len - 3;
    em.fill(0);
    em[1] = 0x01;
    for b in &mut em[2..2 + ps_len] {
        *b = 0xff;
    }
    let t_start = 2 + ps_len + 1;
    em[t_start..t_start + prefix.len()].copy_from_slice(prefix);
    em[t_start + prefix.len()..].copy_from_slice(digest.as_ref());
    Ok(())
}

// --------------------------------------------------------------------------
// PSS (RFC 8017 §8.1). The default salt length is the digest length (the
// profile used by TLS 1.3 and the X.509 PSS parameter set); the
// `*_with_salt_len` / `*_any_salt` variants relax that for general interop.
//
// Two digest parameters throughout the RFC 8017 form: `D` hashes the message
// (and `M'`), `M` drives MGF1. RFC 8017 §8.1 lets them differ
// (`RSASSA-PSS-params` carries a separate `maskGenAlgorithm`); the public
// single-digest methods pass `<D, D>`. The RFC 8702 form takes a SHAKE `X`
// and uses it for both roles (`*_shake`).
// --------------------------------------------------------------------------

/// A SHAKE usable as the RSASSA-PSS hash and mask generation function
/// (RFC 8702 §3.1): SHAKE128 with a 32-octet output or SHAKE256 with a
/// 64-octet output. Sealed - the RFC defines exactly these two pairings and
/// registers an OID for each (`id-RSASSA-PSS-SHAKE128` / `-SHAKE256`).
pub trait PssShake: ExtendableOutput + sealed::Sealed {
    /// The hash output length `hLen` the RFC fixes for this SHAKE (32 or 64
    /// octets); also the salt length of the RFC 8702 §3.1 profile.
    const OUTPUT_LEN: usize;
    /// `[u8; OUTPUT_LEN]`, named as a type so generic code can hold one on
    /// the stack.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;
    /// A zeroed [`Output`](Self::Output).
    fn zeroed_output() -> Self::Output;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::hash::Shake128 {}
    impl Sealed for crate::hash::Shake256 {}
}

impl PssShake for Shake128 {
    const OUTPUT_LEN: usize = 32;
    type Output = [u8; 32];
    fn zeroed_output() -> Self::Output {
        [0u8; 32]
    }
}

impl PssShake for Shake256 {
    const OUTPUT_LEN: usize = 64;
    type Output = [u8; 64];
    fn zeroed_output() -> Self::Output {
        [0u8; 64]
    }
}

/// The hash / mask-generation pair EMSA-PSS is parameterized over: a
/// streaming hash of `H_LEN` octets (for `mHash` and `H = Hash(M')`) and a
/// mask generation function XOR-ed into its destination.
pub(crate) trait PssHasher: Sized {
    /// `hLen`.
    const H_LEN: usize;
    /// A fixed-size buffer holding one hash output (exactly `H_LEN` octets).
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;
    /// A fresh hasher.
    fn new() -> Self;
    /// Feeds `data`.
    fn update(&mut self, data: &[u8]);
    /// The `H_LEN`-octet hash of everything fed so far.
    fn finalize(self) -> Self::Output;
    /// One-shot hash.
    fn digest(data: &[u8]) -> Self::Output {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
    /// XORs `MGF(seed, dst.len())` into `dst`.
    fn mask_xor(seed: &[u8], dst: &mut [u8]);
}

/// RFC 8017 EMSA-PSS: digest `D` for the message hash, MGF1 over digest `M`.
pub(crate) struct Mgf1Scheme<D: Digest, M: Digest>(D, PhantomData<M>);

impl<D: Digest, M: Digest> PssHasher for Mgf1Scheme<D, M> {
    const H_LEN: usize = D::OUTPUT_LEN;
    type Output = D::Output;
    fn new() -> Self {
        Mgf1Scheme(D::new(), PhantomData)
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> D::Output {
        self.0.finalize()
    }
    fn mask_xor(seed: &[u8], dst: &mut [u8]) {
        mgf1_xor::<M>(seed, dst);
    }
}

/// RFC 8702 EMSA-PSS: SHAKE `X` (output `X::OUTPUT_LEN`) as the message hash
/// and, squeezed to the mask length directly, as the mask generation function
/// - `MGF(seed, len) = SHAKE(seed, len)`, no MGF1 counter.
pub(crate) struct ShakeScheme<X: PssShake>(X);

impl<X: PssShake> PssHasher for ShakeScheme<X> {
    const H_LEN: usize = X::OUTPUT_LEN;
    type Output = X::Output;
    fn new() -> Self {
        ShakeScheme(X::new())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> X::Output {
        let mut out = X::zeroed_output();
        self.0.finalize_into(out.as_mut());
        out
    }
    fn mask_xor(seed: &[u8], dst: &mut [u8]) {
        let mut x = X::new();
        x.update(seed);
        let mut reader = x.finalize_xof();
        // Squeezed in fixed-size chunks straight into the XOR so the mask is
        // never materialized (the SHAKE analogue of `mgf1_xor`).
        let mut chunk = [0u8; 64];
        for part in dst.chunks_mut(chunk.len()) {
            let chunk = &mut chunk[..part.len()];
            reader.read(chunk);
            for (d, m) in part.iter_mut().zip(chunk.iter()) {
                *d ^= *m;
            }
        }
    }
}

pub(crate) fn sign_pss<D: Digest, M: Digest, K: RawPrivate, R: RngCore>(
    key: &K,
    msg: &[u8],
    rng: &mut R,
    out: &mut [u8],
) -> Result<(), Error> {
    sign_pss_scheme::<Mgf1Scheme<D, M>, K, R>(key, msg, D::OUTPUT_LEN, rng, out)
}

#[cfg(test)]
pub(crate) fn sign_pss_with_salt_len<D: Digest, M: Digest, K: RawPrivate, R: RngCore>(
    key: &K,
    msg: &[u8],
    salt_len: usize,
    rng: &mut R,
    out: &mut [u8],
) -> Result<(), Error> {
    sign_pss_scheme::<Mgf1Scheme<D, M>, K, R>(key, msg, salt_len, rng, out)
}

#[cfg(test)]
/// RFC 8702 RSASSA-PSS with SHAKE `X` as hash and MGF, salt of `salt_len`
/// octets (the RFC's profile is `X::OUTPUT_LEN`).
pub(crate) fn sign_pss_shake<X: PssShake, K: RawPrivate, R: RngCore>(
    key: &K,
    msg: &[u8],
    salt_len: usize,
    rng: &mut R,
    out: &mut [u8],
) -> Result<(), Error> {
    sign_pss_scheme::<ShakeScheme<X>, K, R>(key, msg, salt_len, rng, out)
}

fn sign_pss_scheme<S: PssHasher, K: RawPrivate, R: RngCore>(
    key: &K,
    msg: &[u8],
    salt_len: usize,
    rng: &mut R,
    out: &mut [u8],
) -> Result<(), Error> {
    let k = key.key_size();
    if out.len() != k {
        return Err(Error::InvalidLength);
    }
    let em_bits = key.modulus_bits() - 1;
    let em_len = em_bits.div_ceil(8);
    // EM is right-aligned in the k-octet block: when the modulus top byte is
    // < 0x80, em_len == k - 1 and the leading octet stays zero.
    out.fill(0);
    emsa_pss_encode::<S, R>(msg, em_bits, salt_len, rng, &mut out[k - em_len..])?;
    // The blinding salt comes from the same source, after the PSS salt, so
    // a seeded source still yields the same signature as before.
    let mut blind = super::blinding::salt_from(rng).map_err(Error::Entropy)?;
    key.raw_private_in_place(out, &blind);
    crate::zeroize::Zeroize::zeroize(&mut blind);
    Ok(())
}

pub(crate) fn verify_pss<D: Digest, M: Digest, K: RawPublic + PublicModulus>(
    key: &K,
    msg: &[u8],
    sig: &[u8],
    em: &mut [u8],
    db: &mut [u8],
) -> Result<(), Error> {
    verify_pss_scheme::<Mgf1Scheme<D, M>, K>(key, msg, sig, Some(D::OUTPUT_LEN), em, db)
}

/// Verifies an RSA-PSS signature requiring the salt to be exactly `salt_len`
/// octets.
pub(crate) fn verify_pss_with_salt_len<D: Digest, M: Digest, K: RawPublic + PublicModulus>(
    key: &K,
    msg: &[u8],
    sig: &[u8],
    salt_len: usize,
    em: &mut [u8],
    db: &mut [u8],
) -> Result<(), Error> {
    verify_pss_scheme::<Mgf1Scheme<D, M>, K>(key, msg, sig, Some(salt_len), em, db)
}

#[cfg(test)]
/// Verifies an RSA-PSS signature, recovering the salt length from the encoded
/// message (accepts any valid salt length).
pub(crate) fn verify_pss_any_salt<D: Digest, M: Digest, K: RawPublic + PublicModulus>(
    key: &K,
    msg: &[u8],
    sig: &[u8],
    em: &mut [u8],
    db: &mut [u8],
) -> Result<(), Error> {
    verify_pss_scheme::<Mgf1Scheme<D, M>, K>(key, msg, sig, None, em, db)
}

/// Verifies an RFC 8702 RSASSA-PSS signature (SHAKE `X` as hash and MGF):
/// `salt_len` as in [`verify_pss_scheme`].
pub(crate) fn verify_pss_shake<X: PssShake, K: RawPublic + PublicModulus>(
    key: &K,
    msg: &[u8],
    sig: &[u8],
    salt_len: Option<usize>,
    em: &mut [u8],
    db: &mut [u8],
) -> Result<(), Error> {
    verify_pss_scheme::<ShakeScheme<X>, K>(key, msg, sig, salt_len, em, db)
}

/// `em` and `db` are both `key_size()`-octet scratch buffers: `em` holds the
/// modulus for the RSAVP1 range check and then the recovered encoded message,
/// `db` the unmasked data block (which is shorter than `k`, so only a prefix is
/// used). `salt_len` is `Some(n)` to require an `n`-octet salt, `None` to
/// recover the length from the encoding.
fn verify_pss_scheme<S: PssHasher, K: RawPublic + PublicModulus>(
    key: &K,
    msg: &[u8],
    sig: &[u8],
    salt_len: Option<usize>,
    em: &mut [u8],
    db: &mut [u8],
) -> Result<(), Error> {
    let k = key.key_size();
    if sig.len() != k || em.len() != k || db.len() != k {
        return Err(Error::InvalidLength);
    }
    // RFC 8017 §5.2.2 RSAVP1 step 1: reject `s >= n` (see verify_pkcs1v15 for
    // why the implicit Montgomery reduction makes this a malleability gap).
    key.modulus_be_into(em);
    if !ct_lt_be(sig, em) {
        return Err(Error::Verification);
    }
    em.copy_from_slice(sig);
    key.raw_public_in_place(em);
    let m: &[u8] = em;
    let em_bits = key.modulus_bits() - 1;
    let em_len = em_bits.div_ceil(8);
    // RFC 8017 §9.1.2 EMSA-PSS-VERIFY step 5 (read as the inverse of EME-PSS
    // step 12 in §8.1.1): when `em_len < k` (modulus top byte < 0x80) the
    // leading `k - em_len` octets of `m` are not part of the encoded message
    // and MUST be zero. Slicing them away silently - as the previous code did
    // - would accept a representative whose high octets are nonzero. With the
    // `s < n` check above this is already implied, but RFC 8017 requires the
    // explicit check, so we keep it.
    if m[..k - em_len].iter().any(|&b| b != 0) {
        return Err(Error::Verification);
    }
    emsa_pss_verify::<S>(msg, &m[k - em_len..], em_bits, salt_len, db)
}

// --------------------------------------------------------------------------
/// MGF1 (RFC 8017 B.2.1) using hash `D`, XOR-ed into `dst` a digest block at a
/// time.
///
/// Every use of MGF1 in this module immediately XORs the mask into a buffer, so
/// generating it in place removes the mask-sized allocation entirely. (Mirrors
/// the shape of the allocation-free MGF1 in `slhdsa::hash`.)
fn mgf1_xor<D: Digest>(seed: &[u8], dst: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut off = 0;
    while off < dst.len() {
        let mut h = D::new();
        h.update(seed);
        h.update(&counter.to_be_bytes());
        let block = h.finalize();
        for (d, m) in dst[off..].iter_mut().zip(block.as_ref().iter()) {
            *d ^= *m;
        }
        off += block.as_ref().len();
        counter += 1;
    }
}

/// Writes the PSS encoded message into `em`, which must be exactly `em_len`
/// (`em_bits.div_ceil(8)`) octets. `S` supplies the message hash and the MGF.
///
/// Everything is built in place. The salt is drawn straight into its final
/// position inside DB, so `m' = 0x00⁸ ‖ mHash ‖ salt` can be streamed into the
/// digest instead of assembled in a buffer, and the DB masking reads `H` out of
/// `em` through a `split_at_mut` so no copy of it is needed either.
fn emsa_pss_encode<S: PssHasher, R: RngCore>(
    msg: &[u8],
    em_bits: usize,
    salt_len: usize,
    rng: &mut R,
    em: &mut [u8],
) -> Result<(), Error> {
    let h_len = S::H_LEN;
    let s_len = salt_len;
    let em_len = em_bits.div_ceil(8);
    // Checked arithmetic: `salt_len` is caller-supplied and a huge value
    // (`usize::MAX - 1`, say) made `h_len + s_len + 2` wrap, passing the
    // bound check and then panicking on the `em[db_len - s_len..]` slice.
    // RFC 8017 §9.1.1 step 3 says "emLen < hLen + sLen + 2 ⇒ encoding error".
    let min_len = h_len
        .checked_add(s_len)
        .and_then(|v| v.checked_add(2))
        .ok_or(Error::MessageTooLong)?;
    if em_len < min_len {
        return Err(Error::MessageTooLong);
    }
    if em.len() != em_len {
        return Err(Error::InvalidLength);
    }

    let m_hash = S::digest(msg);
    let db_len = em_len - h_len - 1;

    // DB = PS(0x00...) ‖ 0x01 ‖ salt, with the salt drawn in place.
    em[..db_len].fill(0);
    rng.try_fill_bytes(&mut em[db_len - s_len..db_len])
        .map_err(Error::Entropy)?;

    // H = Hash(0x00⁸ ‖ mHash ‖ salt), streamed rather than buffered.
    let h = {
        let mut d = S::new();
        d.update(&[0u8; 8]);
        d.update(m_hash.as_ref());
        d.update(&em[db_len - s_len..db_len]);
        d.finalize()
    };
    em[db_len - s_len - 1] = 0x01;
    em[db_len..db_len + h_len].copy_from_slice(h.as_ref());
    em[em_len - 1] = 0xbc;

    // maskedDB = DB ⊕ MGF(H, db_len). `split_at_mut` hands out disjoint
    // borrows of the DB region and the H region, both of which live in `em`.
    let (db_part, tail) = em.split_at_mut(db_len);
    S::mask_xor(&tail[..h_len], db_part);

    let clear = 8 * em_len - em_bits;
    if clear > 0 {
        db_part[0] &= 0xff >> clear;
    }
    Ok(())
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2). `S` supplies the message hash and the
/// MGF.
///
/// `salt_len` selects how the salt length is determined:
/// * `Some(n)` - require the salt to be exactly `n` octets (the `0x01`
///   separator sits at a fixed offset). This is the strict profile mandated
///   by TLS 1.3 / the X.509 PSS parameter set, where `n == S::H_LEN`.
/// * `None` - recover the salt length from the encoded message (the standard
///   variable-salt verify): DB is zero padding, then a single `0x01` octet,
///   then the salt. More interoperable; salt length does not affect PSS
///   security.
fn emsa_pss_verify<S: PssHasher>(
    msg: &[u8],
    em: &[u8],
    em_bits: usize,
    salt_len: Option<usize>,
    db_buf: &mut [u8],
) -> Result<(), Error> {
    let h_len = S::H_LEN;
    let em_len = em.len();
    // Absolute minimum: maskedDB (>= 1 octet) ‖ H ‖ 0xBC.
    if em_len < h_len + 2 || em[em_len - 1] != 0xbc {
        return Err(Error::Verification);
    }

    let db_len = em_len - h_len - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + h_len];

    let clear = 8 * em_len - em_bits;
    if clear > 0 && masked_db[0] & (0xffu8 << (8 - clear)) != 0 {
        return Err(Error::Verification);
    }

    if db_buf.len() < db_len {
        return Err(Error::InvalidLength);
    }
    let db = &mut db_buf[..db_len];
    db.copy_from_slice(masked_db);
    S::mask_xor(h, db);
    if clear > 0 {
        db[0] &= 0xff >> clear;
    }

    // Locate the `PS ‖ 0x01 ‖ salt` structure of DB and extract the salt.
    let salt: &[u8] = match salt_len {
        Some(n) => {
            // Fixed salt length: the 0x01 separator sits at a known offset.
            // `n` is caller-supplied, so `n + 1` must not wrap - an
            // `usize::MAX` salt length used to wrap to 0, pass this bound
            // check, and then index `db[ps_len]` out of bounds.
            if n.checked_add(1).is_none_or(|need| db_len < need) {
                return Err(Error::Verification);
            }
            let ps_len = db_len - n - 1;
            if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
                return Err(Error::Verification);
            }
            &db[ps_len + 1..]
        }
        None => {
            // Recover the salt length: the first non-zero DB octet must be
            // exactly 0x01 (everything before it is the zero PS).
            match db.iter().position(|&b| b != 0) {
                Some(i) if db[i] == 0x01 => &db[i + 1..],
                _ => return Err(Error::Verification),
            }
        }
    };

    let m_hash = S::digest(msg);
    // m' = 0x00⁸ ‖ mHash ‖ salt, streamed into the digest (see emsa_pss_encode).
    let h_prime = {
        let mut d = S::new();
        d.update(&[0u8; 8]);
        d.update(m_hash.as_ref());
        d.update(salt);
        d.finalize()
    };

    // Both inputs are derived from public values, but the codebase uses
    // constant-time comparison throughout for hygiene.
    if bool::from(h_prime.as_ref().ct_eq(h)) {
        Ok(())
    } else {
        Err(Error::Verification)
    }
}

#[cfg(test)]
mod tests {
    use crate::bignum::BoxedUint;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    // F4: RSAVP1 step 1 (`s < n`) + strict PSS leading-octet check.
    // ----------------------------------------------------------------------

    // These run on the embedded test key, parsed from a PEM fixture (`der`).
    use crate::bignum::Uint;
    use crate::rsa::Error;
    use crate::rsa::RsaPrivateKey;
    use crate::test_util::rsa_test_key_a;

    /// A const-generic private key holding the embedded 2048-bit test key but
    /// carried in **33 limbs** (`k = 264` octets) instead of the minimal 32.
    ///
    /// Because the modulus only occupies ~2048 of the 2112 available bits, its
    /// top 8 octets are zero (`n < 2^(8·k)` with margin). This buys two things
    /// the minimal-width boxed keys cannot give a test:
    ///  * `s + n < 2^2048 + 2^2048 < 2^2112`, so the malleable representative
    ///    `s + n` fits in `k = 264` octets and round-trips as a value `>= n` -
    ///    the exact thing RSAVP1 step 1 must reject. With a full-width modulus
    ///    `s + n` would overflow `k` octets and not be expressible.
    ///  * `em_len = ceil(2047/8) = 256 < k`, so `k - em_len = 8` leading octets
    ///    are dropped by `verify_pss` - exercising the strict leading-octet
    ///    zero-check (RFC 8017 §9.1.2, F4 part 2).
    ///
    /// Built via `from_components` (no primes → unblinded path), which is fine:
    /// signing correctness only needs `d`.
    fn widened_test_key_33() -> RsaPrivateKey<33> {
        let key = rsa_test_key_a();
        let widen = |v: &Uint<32>| -> Uint<33> {
            let mut be = [0u8; 33 * 8];
            // Right-align the 32-limb big-endian bytes into the 33-limb buffer.
            v.write_be_bytes(&mut be[8..]);
            Uint::<33>::from_be_bytes(&be)
        };
        RsaPrivateKey::<33>::from_components(
            widen(key.modulus()),
            widen(key.exponent()),
            widen(key.private_exponent()),
        )
        .expect("the test modulus is odd")
    }

    /// Re-serializes `s + n` to exactly `k` big-endian octets. Asserts the sum
    /// still fits in `k` octets (requires a non-full-width modulus).
    fn sig_plus_modulus(sig: &[u8], n: &Uint<33>) -> alloc::vec::Vec<u8> {
        let k = sig.len();
        let s = BoxedUint::from_be_bytes(sig);
        let n_boxed = BoxedUint::from_be_bytes(&{
            let mut b = alloc::vec![0u8; k];
            n.write_be_bytes(&mut b);
            b
        });
        let sum = s.add(&n_boxed);
        assert!(
            sum.bit_len() <= 8 * k,
            "s + n overflowed k octets - test needs a non-full-width modulus"
        );
        sum.to_be_bytes(k)
    }

    /// (a) A genuine signature still verifies, and (b) `s + n` (re-serialized to
    /// the `k`-octet key width) is rejected, for PKCS#1 v1.5 on the
    /// **const-generic** verify path.
    ///
    /// PKCS#1 v1.5 sizes the encoded message to `k = LIMBS·8` octets, so the
    /// widened (over-provisioned-limb) key cannot be used here - its EM would
    /// exceed the modulus and signing would not round-trip. We instead use the
    /// natural 32-limb 2048-bit key (full width) and, like the boxed sibling
    /// test, scan messages for one whose `s + n` still fits in `k` octets.
    #[test]
    fn pkcs1v15_rejects_s_plus_n() {
        let sk = rsa_test_key_a();
        let pk = sk.public_key();
        let n = {
            let mut nb = [0u8; 256];
            sk.modulus().write_be_bytes(&mut nb);
            BoxedUint::from_be_bytes(&nb)
        };
        let k = 256;

        for i in 0u32..256 {
            let mut msg = *b"f4-cg-s-plus-n-0000";
            msg[15..].copy_from_slice(&i.to_be_bytes());
            let sig = sk.sign_pkcs1v15::<Sha256>(&msg).unwrap();
            // (a) the honest signature verifies on the const-generic path.
            pk.verify_pkcs1v15::<Sha256>(&msg, &sig).unwrap();

            let s = BoxedUint::from_be_bytes(&sig);
            let sum = s.add(&n);
            if sum.bit_len() > 8 * k {
                continue; // s + n overflows k octets - not representable.
            }
            // (b) s + n is the malleable representative - must be rejected.
            let mal = sum.to_be_bytes(k);
            assert_ne!(mal, sig, "s + n must differ from s");
            assert_eq!(
                pk.verify_pkcs1v15::<Sha256>(&msg, &mal),
                Err(Error::Verification),
                "const-generic: s + n must be rejected (RSAVP1 step 1)"
            );
            return;
        }
        panic!("no message yielded a representable s + n in 256 tries");
    }

    /// (a) A genuine PSS signature still verifies, and (b) `s + n` is rejected.
    /// The widened modulus also drives `verify_pss` through the leading-octet
    /// drop (`k - em_len = 8 > 0`), so part (a) doubles as the strict
    /// leading-zero-octet path (F4 part 2): a correct zero-check accepts a
    /// legitimately zero-padded `m`.
    #[test]
    fn pss_rejects_s_plus_n_and_exercises_leading_octet() {
        let sk = widened_test_key_33();
        let pk = sk.public_key();

        // Confirm the leading-octet path is exercised: k - em_len > 0.
        let k = 33 * 8;
        let em_len = (pk.modulus().bit_len() - 1).div_ceil(8);
        assert!(
            k - em_len > 0,
            "expected a non-full-width modulus (k - em_len = {})",
            k - em_len
        );

        let mut rng = HmacDrbg::<Sha256>::new(b"f4-pss", b"nonce", &[]);
        let msg = b"f4 pss";
        let sig = sk.sign_pss::<Sha256, _>(msg, &mut rng).unwrap();

        // (a) valid signature verifies through the leading-octet drop path.
        pk.verify_pss::<Sha256>(msg, &sig).unwrap();

        // (b) s + n must be rejected.
        let mal = sig_plus_modulus(&sig, pk.modulus());
        assert_ne!(mal, sig, "s + n must differ from s");
        assert_eq!(
            pk.verify_pss::<Sha256>(msg, &mal),
            Err(Error::Verification),
            "PSS s + n must be rejected (RSAVP1 step 1)"
        );
    }

    /// The boxed verify path (minimal-width modulus) also rejects `s + n`.
    /// A full-width 2048-bit modulus has the top bit set, so `s + n` overflows
    /// `k` octets for roughly half of all signatures; we scan messages until we
    /// find one whose `s + n` still fits in `k` octets (and is therefore a
    /// representable value `>= n`), then assert it is rejected.
    #[test]
    fn boxed_pkcs1v15_rejects_s_plus_n() {
        let key = rsa_test_key_a();
        let mut nb = [0u8; 256];
        key.modulus().write_be_bytes(&mut nb);
        let mut eb = [0u8; 256];
        key.exponent().write_be_bytes(&mut eb);
        let boxed_pk = crate::rsa::BoxedRsaPublicKey::new(
            BoxedUint::from_be_bytes(&nb),
            BoxedUint::from_be_bytes(&eb),
        );
        let n = BoxedUint::from_be_bytes(&nb);
        let k = 256;

        for i in 0u32..256 {
            let mut msg = *b"f4-boxed-s-plus-n-0000";
            msg[18..].copy_from_slice(&i.to_be_bytes());
            let sig = key.sign_pkcs1v15::<Sha256>(&msg).unwrap();
            // Sanity: the honest signature verifies on the boxed path.
            boxed_pk.verify_pkcs1v15::<Sha256>(&msg, &sig).unwrap();

            let s = BoxedUint::from_be_bytes(&sig);
            let sum = s.add(&n);
            if sum.bit_len() > 8 * k {
                continue; // s + n overflows k octets - not representable here.
            }
            let mal = sum.to_be_bytes(k);
            assert_ne!(mal, sig);
            assert_eq!(
                boxed_pk.verify_pkcs1v15::<Sha256>(&msg, &mal),
                Err(Error::Verification),
                "boxed: s + n must be rejected (RSAVP1 step 1)"
            );
            return; // found a representable s + n and asserted rejection.
        }
        panic!("no message yielded a representable s + n in 256 tries");
    }

    /// Direct unit test for the constant-time big-endian comparator used by the
    /// RSAVP1 check, covering equal / less / greater across byte positions.
    #[test]
    fn ct_lt_be_matches_integer_order() {
        let cases: &[(&[u8], &[u8], bool)] = &[
            (&[0, 0, 0], &[0, 0, 0], false), // equal
            (&[0, 0, 1], &[0, 0, 2], true),  // differ in LSB
            (&[0, 1, 0], &[0, 2, 0], true),  // differ in middle
            (&[1, 0, 0], &[2, 0, 0], true),  // differ in MSB
            (&[2, 0, 0], &[1, 0, 0], false), // greater in MSB
            (&[0, 2, 0], &[1, 0, 0], true),  // MSB dominates over middle
            (&[0xff, 0xff], &[0xff, 0xff], false),
            (&[0x7f, 0xff], &[0x80, 0x00], true),
        ];
        for (a, b, want) in cases {
            assert_eq!(super::ct_lt_be(a, b), *want, "ct_lt_be({a:?}, {b:?})");
        }
    }

    // ----------------------------------------------------------------------
    // RFC 8702: SHAKE as the PSS hash and mask generation function.
    // ----------------------------------------------------------------------

    use super::{Mgf1Scheme, PssHasher, PssShake, ShakeScheme};
    use crate::hash::{Shake128, Shake256};
    use crate::rng::RngCore;

    /// The RFC 8702 §3.1 mask is the XOF itself: `MGF(seed, len) = SHAKE(seed)`
    /// squeezed to `len` octets, with no MGF1 counter. Checked at the
    /// `emLen − hLen − 1` lengths a 2048-bit key produces, plus a length that
    /// crosses several SHAKE rate boundaries, against the one-shot `xof`.
    #[test]
    fn shake_mask_is_the_xof_output() {
        fn check<X: PssShake>(seed: &[u8], len: usize) {
            let mut expect = alloc::vec![0u8; len];
            X::xof(seed, &mut expect);
            let mut got = alloc::vec![0u8; len];
            <ShakeScheme<X>>::mask_xor(seed, &mut got);
            assert_eq!(got, expect, "hLen={} len={len}", X::OUTPUT_LEN);
            // XOR semantics: masking a nonzero buffer flips it by the mask.
            let mut buf = alloc::vec![0xa5u8; len];
            <ShakeScheme<X>>::mask_xor(seed, &mut buf);
            for (b, e) in buf.iter().zip(expect.iter()) {
                assert_eq!(*b ^ 0xa5, *e);
            }
        }
        let seed = [0x42u8; 32];
        check::<Shake128>(&seed, 256 - 32 - 1);
        check::<Shake256>(&seed, 256 - 64 - 1);
        check::<Shake128>(&seed, 1000);
        check::<Shake256>(&seed, 1000);
        check::<Shake128>(b"", 0);
        // And the MGF1 scheme is still MGF1, not the SHAKE squeeze: the two
        // differ on the same seed.
        let mut mgf1 = alloc::vec![0u8; 64];
        <Mgf1Scheme<crate::hash::Sha3_256, crate::hash::Sha3_256>>::mask_xor(&seed, &mut mgf1);
        let mut shake = alloc::vec![0u8; 64];
        <ShakeScheme<Shake128>>::mask_xor(&seed, &mut shake);
        assert_ne!(mgf1, shake);
    }

    /// Pins the RFC 8702 encoding structure by building it by hand - `mHash
    /// = SHAKE(M, hLen)`, `H = SHAKE(0⁸ ‖ mHash ‖ salt, hLen)`, `maskedDB =
    /// DB ⊕ SHAKE(H, emLen − hLen − 1)`, trailer `0xbc` - with a DRBG salt,
    /// and comparing against `emsa_pss_encode` driven by an identically
    /// seeded DRBG. Then `emsa_pss_verify` accepts it at exactly `hLen`
    /// (strict and recovered) and rejects a wrong salt length.
    #[test]
    fn shake_pss_encoding_structure() {
        fn check<X: PssShake>(msg: &[u8], em_bits: usize) {
            let h_len = X::OUTPUT_LEN;
            let s_len = h_len;
            let em_len = em_bits.div_ceil(8);
            let db_len = em_len - h_len - 1;
            let drbg = || HmacDrbg::<Sha256>::new(b"emsa-shake-pss", b"nonce", &[]);

            // By hand.
            let mut salt = alloc::vec![0u8; s_len];
            drbg().fill_bytes(&mut salt);
            let mut m_hash = alloc::vec![0u8; h_len];
            X::xof(msg, &mut m_hash);
            let mut h = alloc::vec![0u8; h_len];
            {
                let mut x = X::new();
                x.update(&[0u8; 8]);
                x.update(&m_hash);
                x.update(&salt);
                x.finalize_into(&mut h);
            }
            let mut db = alloc::vec![0u8; db_len];
            db[db_len - s_len - 1] = 0x01;
            db[db_len - s_len..].copy_from_slice(&salt);
            let mut mask = alloc::vec![0u8; db_len];
            X::xof(&h, &mut mask);
            for (d, m) in db.iter_mut().zip(mask.iter()) {
                *d ^= *m;
            }
            db[0] &= 0xff >> (8 * em_len - em_bits);
            let mut expect = db;
            expect.extend_from_slice(&h);
            expect.push(0xbc);

            // Through the encoder.
            let mut em = alloc::vec![0u8; em_len];
            super::emsa_pss_encode::<ShakeScheme<X>, _>(msg, em_bits, s_len, &mut drbg(), &mut em)
                .unwrap();
            assert_eq!(em, expect, "hLen={h_len} emBits={em_bits}");

            let mut scratch = alloc::vec![0u8; em_len];
            super::emsa_pss_verify::<ShakeScheme<X>>(msg, &em, em_bits, Some(s_len), &mut scratch)
                .unwrap();
            super::emsa_pss_verify::<ShakeScheme<X>>(msg, &em, em_bits, None, &mut scratch)
                .unwrap();
            assert_eq!(
                super::emsa_pss_verify::<ShakeScheme<X>>(
                    msg,
                    &em,
                    em_bits,
                    Some(s_len - 1),
                    &mut scratch
                ),
                Err(Error::Verification)
            );
            assert_eq!(
                super::emsa_pss_verify::<ShakeScheme<X>>(
                    b"other",
                    &em,
                    em_bits,
                    Some(s_len),
                    &mut scratch
                ),
                Err(Error::Verification)
            );
        }
        check::<Shake128>(b"rfc 8702", 2047);
        check::<Shake256>(b"rfc 8702", 2047);
        check::<Shake128>(b"", 1023);
        check::<Shake256>(b"", 3071);
    }
}
