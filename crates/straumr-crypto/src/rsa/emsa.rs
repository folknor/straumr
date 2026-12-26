//! EMSA padding for RSA signatures (RFC 8017 §9).
//!
//! Everything here is about octets, and nothing about keys. The primitives that turn an
//! encoded message into a signature and back are methods of the keys,
//! `BoxedRsaPrivateKey::sign_encoded` and `BoxedRsaPublicKey::recover`.
//!
//! No mask and no `m'` of PSS is ever assembled: `m'` is streamed into the digest, and the
//! mask generation function XORs its mask directly into the destination ([`mgf1_xor`],
//! [`PssHasher::mask_xor`]).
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
use crate::ct::ConstantTimeEq;
use crate::hash::{Digest, ExtendableOutput, Shake128, Shake256, XofReader};
use alloc::{vec, vec::Vec};
use core::marker::PhantomData;

// --------------------------------------------------------------------------
// PKCS#1 v1.5
// --------------------------------------------------------------------------

/// Whether `k` octets have room for the encoding: the DigestInfo, eight octets of
/// padding at least and three fixed ones (RFC 8017 §9.2).
pub(super) fn pkcs1_fits<D: Pkcs1Digest>(k: usize) -> bool {
    k >= D::DIGEST_INFO_PREFIX.len() + D::OUTPUT_LEN + 11
}

/// Whether `em_len` octets have room for a digest, a salt and two fixed octets
/// (RFC 8017 §9.1.1).
pub(super) fn pss_fits(h_len: usize, salt_len: usize, em_len: usize) -> bool {
    h_len
        .checked_add(salt_len)
        .and_then(|len| len.checked_add(2))
        .is_some_and(|minimum| minimum <= em_len)
}

/// EMSA-PKCS1-v1_5 (RFC 8017 §9.2) in `k` octets:
/// `0x00 || 0x01 || PS(0xff...) || 0x00 || DigestInfo`.
pub(super) fn pkcs1_encode<D: Pkcs1Digest>(msg: &[u8], k: usize) -> Result<Vec<u8>, Error> {
    if !pkcs1_fits::<D>(k) {
        return Err(Error::MessageTooLong);
    }
    let digest = D::digest(msg);
    let (prefix, digest) = (D::DIGEST_INFO_PREFIX, digest.as_ref());
    let mut em = vec![0xff; k];
    let info = k - prefix.len() - digest.len();
    em[..2].copy_from_slice(&[0x00, 0x01]);
    em[info - 1] = 0x00;
    em[info..info + prefix.len()].copy_from_slice(prefix);
    em[info + prefix.len()..].copy_from_slice(digest);
    Ok(em)
}

// --------------------------------------------------------------------------
// PssSpec binds the salt policy to either MGF1 with two independently
// selected digests or SHAKE for both hashing and mask generation.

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
pub trait PssHasher: Sized + sealed::Sealed {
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
pub struct Mgf1Scheme<D: Digest, M: Digest = D>(D, PhantomData<M>);

impl<D: Digest, M: Digest> sealed::Sealed for Mgf1Scheme<D, M> {}
impl<X: PssShake> sealed::Sealed for ShakeScheme<X> {}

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
pub struct ShakeScheme<X: PssShake>(X);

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

// --------------------------------------------------------------------------
/// MGF1 (RFC 8017 B.2.1) using hash `D`, XOR-ed into `dst` a digest block at a
/// time.
///
/// Every use of MGF1 in this module immediately XORs the mask into a buffer, so
/// generating it in place removes the mask-sized allocation entirely.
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

/// EMSA-PSS-ENCODE (RFC 8017 §9.1.1): the encoded message, `em_bits.div_ceil(8)` octets
/// long. `S` supplies the message hash and the MGF. `fill_salt` gets the place of the salt
/// once there is known to be room.
///
/// Everything is built in place. The salt goes straight into its final
/// position inside DB, so `m' = 0x00⁸ ‖ mHash ‖ salt` can be streamed into the
/// digest instead of assembled in a buffer, and the DB masking reads `H` out of
/// `em` through a `split_at_mut` so no copy of it is needed either.
pub(super) fn pss_encode<S: PssHasher>(
    msg: &[u8],
    em_bits: usize,
    salt_len: usize,
    fill_salt: impl FnOnce(&mut [u8]) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let h_len = S::H_LEN;
    let s_len = salt_len;
    let em_len = em_bits.div_ceil(8);
    if !pss_fits(h_len, s_len, em_len) {
        return Err(Error::MessageTooLong);
    }
    let mut em = vec![0; em_len];

    let m_hash = S::digest(msg);
    let db_len = em_len - h_len - 1;

    // DB = PS(0x00...) ‖ 0x01 ‖ salt, with the salt filled in place.
    fill_salt(&mut em[db_len - s_len..db_len])?;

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
    Ok(em)
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2). `S` supplies the message hash and the
/// MGF. DB is unmasked where it stands, so `em` is of no use to anybody afterwards.
///
/// `salt_len` selects how the salt length is determined:
/// * `Some(n)` - require the salt to be exactly `n` octets (the `0x01`
///   separator sits at a fixed offset). TLS requires `n == S::H_LEN`.
///   Parameterized X.509 signatures specify their own length.
/// * `None` - recover the salt length from the encoded message (the standard
///   variable-salt verify): DB is zero padding, then a single `0x01` octet,
///   then the salt. More interoperable; salt length does not affect PSS
///   security.
pub(super) fn pss_verify<S: PssHasher>(
    msg: &[u8],
    em: &mut [u8],
    em_bits: usize,
    salt_len: Option<usize>,
) -> Result<(), Error> {
    let h_len = S::H_LEN;
    let em_len = em.len();
    // Absolute minimum: maskedDB (>= 1 octet) ‖ H ‖ 0xBC.
    if em_len < h_len + 2 || em[em_len - 1] != 0xbc {
        return Err(Error::Verification);
    }

    let db_len = em_len - h_len - 1;
    let (db, tail) = em.split_at_mut(db_len);
    let h = &tail[..h_len];

    let clear = 8 * em_len - em_bits;
    if clear > 0 && db[0] & (0xffu8 << (8 - clear)) != 0 {
        return Err(Error::Verification);
    }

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
    // m' = 0x00⁸ ‖ mHash ‖ salt, streamed into the digest (see pss_encode).
    let h_prime = {
        let mut d = S::new();
        d.update(&[0u8; 8]);
        d.update(m_hash.as_ref());
        d.update(salt);
        d.finalize()
    };

    // Both inputs are derived from public values, but the codebase uses
    // constant-time comparison throughout for hygiene.
    if h_prime.as_ref().ct_eq(h).declassify() {
        Ok(())
    } else {
        Err(Error::Verification)
    }
}

#[cfg(test)]
mod tests {
    use crate::rsa::{PssSalt, PssSpec};

    use crate::bignum::BoxedUint;
    use crate::hash::Sha256;
    // These run on the embedded test key, parsed from a PEM fixture (`der`).
    use crate::rsa::Error;
    use crate::test_util::rsa_test_key_a;

    /// (a) A genuine PSS signature still verifies, and (b) `s + n` is rejected.
    /// The widened modulus also drives verification through the leading-octet
    /// drop (`k - em_len = 8 > 0`), so part (a) doubles as the strict
    /// leading-zero-octet path: a correct check accepts a legitimately
    /// zero-padded `m`.
    #[test]
    fn pss_rejects_s_plus_n_and_exercises_leading_octet() {
        // Deliberately overprovision the test buffers by one limb so
        // both s + n and a leading octet before EM fit.
        let mut sk = rsa_test_key_a();
        let mut pk = sk.public_key().clone();
        sk.public.k += 8;
        pk.k += 8;

        // Confirm the leading-octet path is exercised: k - em_len > 0.
        let k = 33 * 8;
        let em_len = (pk.modulus().bit_len() - 1).div_ceil(8);
        assert!(
            k - em_len > 0,
            "expected a non-full-width modulus (k - em_len = {})",
            k - em_len
        );

        let mut rng = crate::test_util::drbg(b"s-plus-n-pss", b"nonce");
        let msg = b"s + n pss";
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&sk, msg, &mut rng)
            .unwrap();

        // (a) valid signature verifies through the leading-octet drop path.
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(&pk, msg, &sig)
            .unwrap();

        // (b) s + n must be rejected.
        let mal = BoxedUint::from_be_bytes(&sig)
            .add(pk.modulus())
            .to_be_bytes(k);
        assert_ne!(mal, sig, "s + n must differ from s");
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(&pk, msg, &mal),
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
        let boxed_pk = crate::rsa::BoxedRsaPublicKey::try_new(
            BoxedUint::from_be_bytes(&nb),
            BoxedUint::from_be_bytes(&eb),
        )
        .unwrap();
        let n = BoxedUint::from_be_bytes(&nb);
        let k = 256;

        for i in 0u32..256 {
            let msg = i.to_be_bytes();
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
    /// and comparing against `pss_encode` driven by an identically
    /// seeded DRBG. Then `pss_verify` accepts it at exactly `hLen`
    /// (strict and recovered) and rejects a wrong salt length.
    #[test]
    fn shake_pss_encoding_structure() {
        fn check<X: PssShake>(msg: &[u8], em_bits: usize) {
            let h_len = X::OUTPUT_LEN;
            let s_len = h_len;
            let em_len = em_bits.div_ceil(8);
            let db_len = em_len - h_len - 1;
            let drbg = || crate::test_util::drbg(b"emsa-shake-pss", b"nonce");

            // By hand.
            let mut salt = alloc::vec![0u8; s_len];
            drbg().try_fill_bytes(&mut salt).unwrap();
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
            let fill = |salt: &mut [u8]| drbg().try_fill_bytes(salt).map_err(Error::Entropy);
            let em = super::pss_encode::<ShakeScheme<X>>(msg, em_bits, s_len, fill).unwrap();
            assert_eq!(em, expect, "hLen={h_len} emBits={em_bits}");

            let verify = |msg: &[u8], salt_len| {
                super::pss_verify::<ShakeScheme<X>>(msg, &mut em.clone(), em_bits, salt_len)
            };
            assert_eq!(verify(msg, Some(s_len)), Ok(()));
            assert_eq!(verify(msg, None), Ok(()));
            assert_eq!(verify(msg, Some(s_len - 1)), Err(Error::Verification));
            assert_eq!(verify(b"other", Some(s_len)), Err(Error::Verification));
        }
        check::<Shake128>(b"rfc 8702", 2047);
        check::<Shake256>(b"rfc 8702", 2047);
        check::<Shake128>(b"", 1023);
        check::<Shake256>(b"", 3071);
    }
}
