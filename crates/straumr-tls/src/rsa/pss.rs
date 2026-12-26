//! Parameterized RSA-PSS signatures.
use super::emsa::{self, RawPrivate, RawPublic};
use super::private_op::{ambient_salt, salt_from};
use super::{BoxedRsaPrivateKey, BoxedRsaPublicKey, Error, PssHasher};
use crate::rng::{CryptoRng, RngCore};
use alloc::{vec, vec::Vec};
use core::marker::PhantomData;

/// Salt policy for PSS. Only verification can recover a salt length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PssSalt {
    /// Require the message digest length.
    Digest,
    /// Require exactly this many octets.
    Exact(usize),
}

/// A hash and mask pair (Mgf1Scheme or ShakeScheme) and a salt policy.
pub struct PssSpec<S> {
    scheme: PhantomData<S>,
    salt: PssSalt,
}

impl<S: PssHasher> PssSpec<S> {
    /// Bind a salt policy to this hash and mask pair.
    pub const fn new(salt: PssSalt) -> Self {
        Self {
            scheme: PhantomData,
            salt,
        }
    }

    /// The required salt length in octets.
    pub const fn salt_len(&self) -> usize {
        match self.salt {
            PssSalt::Digest => S::H_LEN,
            PssSalt::Exact(len) => len,
        }
    }

    /// Whether the modulus is long enough for a signature with this hash and salt.
    /// Signing with a shorter one is [`Error::MessageTooLong`]. Whether that length
    /// is safe is another question.
    pub(crate) fn fits(&self, key: &BoxedRsaPublicKey) -> bool {
        let em_len = (key.modulus_bits() - 1).div_ceil(8);
        emsa::pss_fits(S::H_LEN, self.salt_len(), em_len)
    }

    /// Sign with a fresh salt. Any-length recovery is verification-only.
    ///
    /// `rng` also blinds the private operation, so it has to be unpredictable:
    ///
    /// ```compile_fail,E0277
    /// use straumr_tls::{hash::Sha256, rng::RngCore, rsa::*};
    /// fn sign(key: &BoxedRsaPrivateKey, unmarked: &mut impl RngCore) {
    ///     let _ = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).sign(key, b"m", unmarked);
    /// }
    /// ```
    pub fn sign(
        &self,
        key: &BoxedRsaPrivateKey,
        msg: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, Error> {
        let mut out = Self::encode(&key.public, msg, self.salt_len(), |salt| {
            rng.try_fill_bytes(salt).map_err(Error::Entropy)
        })?;
        let blinding = salt_from(rng).map_err(Error::Entropy)?;
        key.raw_private_in_place(&mut out, &blinding)?;
        Ok(out)
    }

    /// Sign with this very salt, for signatures that have to come out the same every
    /// time. The salt is no secret, since whoever verifies the signature reads it there,
    /// and `verify` needs its length.
    ///
    /// The salt that blinds the private operation is another one and not up to the caller.
    /// It is made as for [`sign_pkcs1v15`](BoxedRsaPrivateKey::sign_pkcs1v15).
    ///
    /// # Errors
    /// [`Error::MessageTooLong`] if the modulus has no room for a salt of this length.
    pub(crate) fn sign_with_salt(
        key: &BoxedRsaPrivateKey,
        msg: &[u8],
        salt: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut out = Self::encode(&key.public, msg, salt.len(), |place| {
            place.copy_from_slice(salt);
            Ok(())
        })?;
        key.raw_private_in_place(&mut out, &ambient_salt())?;
        Ok(out)
    }

    /// The representative of `msg` that the private operation takes, as wide as the
    /// modulus. `fill_salt` gets the place of the salt once there is known to be room.
    fn encode(
        key: &BoxedRsaPublicKey,
        msg: &[u8],
        salt_len: usize,
        fill_salt: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Vec<u8>, Error> {
        let em_bits = key.modulus_bits() - 1;
        // EM is right-aligned. When modBits ≡ 1 mod 8, it is one octet shorter than
        // the modulus and the leading octet stays zero.
        let start = key.k - em_bits.div_ceil(8);
        let mut out = vec![0; key.k];
        emsa::emsa_pss_encode::<S>(msg, em_bits, salt_len, fill_salt, &mut out[start..])?;
        Ok(out)
    }

    /// Verify the message with the configured hash, mask and salt policy.
    pub fn verify(&self, key: &BoxedRsaPublicKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0; key.k], vec![0; key.k]);
        emsa::verify_pss_scheme::<S, _>(key, msg, sig, Some(self.salt_len()), &mut em, &mut db)
    }

    /// Verify while recovering the salt length from the encoding.
    ///
    /// ```compile_fail,E0599
    /// use straumr_tls::{hash::Sha256, rsa::*};
    /// let _ = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Any);
    /// ```
    pub fn verify_any_salt(key: &BoxedRsaPublicKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0; key.k], vec![0; key.k]);
        emsa::verify_pss_scheme::<S, _>(key, msg, sig, None, &mut em, &mut db)
    }
}

// The tests run on the embedded test keys, parsed from PEM fixtures.
#[cfg(test)]
mod tests {
    use crate::hash::{Sha1, Sha256, Sha384, Shake128, Shake256};
    use crate::rng::HmacDrbg;
    use crate::rsa::{Error, Mgf1Scheme, PssSalt, PssSpec, ShakeScheme};
    use crate::test_util::rsa_test_key_a;

    /// RFC 8702 round trip, for both SHAKEs: the
    /// profile signature verifies strictly, at its explicit salt length and
    /// with salt recovery; a wrong message, the other SHAKE, a wrong salt
    /// length and the MGF1 verifiers over the SHA-3 digests all reject it.
    /// Explicit salt lengths round-trip too.
    #[test]
    fn shake_pss_roundtrip() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::fixed(b"rsa-pss-shake", b"nonce", &[]);

        let sig = PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        assert_eq!(sig.len(), 256);
        PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest)
            .verify(pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(32))
            .verify(pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake128>>::verify_any_salt(pk, b"m", &sig).unwrap();
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(pk, b"other", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::verify_any_salt(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(20)).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        // SHAKE128-as-XOF is not SHA3-256 + MGF1-SHA3-256.
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_256>>::new(PssSalt::Digest)
                .verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_256>>::verify_any_salt(pk, b"m", &sig),
            Err(Error::Verification)
        );

        let sig = PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .verify(pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Exact(64))
            .verify(pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::verify_any_salt(pk, b"m", &sig).unwrap();
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_512>>::new(PssSalt::Digest)
                .verify(pk, b"m", &sig),
            Err(Error::Verification)
        );

        for &slen in &[0usize, 20, 64] {
            let sig = PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen))
                .sign(&key, b"m", &mut r)
                .unwrap();
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen))
                .verify(pk, b"m", &sig)
                .unwrap();
            PssSpec::<ShakeScheme<Shake128>>::verify_any_salt(pk, b"m", &sig).unwrap();
            assert_eq!(
                PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen + 1))
                    .verify(pk, b"m", &sig),
                Err(Error::Verification)
            );
            if slen != 32 {
                assert_eq!(
                    PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
                    Err(Error::Verification)
                );
            }
        }
        // Oversized salt lengths are errors, never panics (as for MGF1).
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Exact(usize::MAX))
                .sign(&key, b"m", &mut r),
            Err(Error::MessageTooLong)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Exact(usize::MAX))
                .verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
    }

    /// Explicit and default MGF1 digests agree for the same salt.
    #[test]
    fn mgf_with_equal_digests_matches_default() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let drbg = || HmacDrbg::<Sha256>::fixed(b"rsa-pss-mgf-eq", b"nonce", &[]);
        let a = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut drbg())
            .unwrap();
        let b = PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut drbg())
            .unwrap();
        assert_eq!(a, b);
        let a = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
            .sign(&key, b"m", &mut drbg())
            .unwrap();
        let b = PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Exact(20))
            .sign(&key, b"m", &mut drbg())
            .unwrap();
        assert_eq!(a, b);
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
            .verify(pk, b"m", &a)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Exact(20))
            .verify(pk, b"m", &a)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(pk, b"m", &a).unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::verify_any_salt(pk, b"m", &a).unwrap();
        let std = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut drbg())
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", &std)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", &std)
            .unwrap();
    }

    /// A `<SHA-256, MGF1-SHA-1>` signature (the OpenSSL / Wycheproof
    /// `sha256_mgf1sha1` profile) verifies under exactly that pair: the
    /// single-digest verifier and every other pairing must reject it.
    #[test]
    fn distinct_mgf_hash_binds_both_digests() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::fixed(b"rsa-pss-mgf-sha1", b"nonce", &[]);
        let sig = PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
            .verify(pk, b"m", &sig)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(32))
            .verify(pk, b"m", &sig)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::verify_any_salt(pk, b"m", &sig).unwrap();
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest).verify(pk, b"other", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha1>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha384>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha1, Sha256>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha256>>::verify_any_salt(pk, b"m", &sig),
            Err(Error::Verification)
        );
        // The salt length still follows the message hash `D`, not `M`.
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(20)).verify(pk, b"m", &sig),
            Err(Error::Verification)
        );
    }

    #[test]
    fn sign_verify_roundtrip() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::fixed(b"rsa-pss", b"nonce", &[]);

        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"pss message", &mut r)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"pss message", &sig)
            .unwrap();

        // Wrong message fails.
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(pk, b"other", &sig),
            Err(Error::Verification)
        );
        // Tampered signature fails.
        let mut bad = sig.clone();
        bad[20] ^= 1;
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(pk, b"pss message", &bad),
            Err(Error::Verification)
        );
    }

    #[test]
    fn pss_is_randomized() {
        // Two signatures over the same message differ (random salt).
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::fixed(b"rsa-pss-rand", b"nonce", &[]);
        let a = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        let b = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        assert_ne!(a, b);
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", &a)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", &b)
            .unwrap();
    }

    /// The source is asked for the salt of the signature and then for that of the
    /// blinding, and for neither if the modulus has no room. An empty salt is asked for
    /// too, since the source may fail at that.
    #[test]
    fn signing_asks_its_source_in_order() {
        use crate::rng::{CryptoRng, RngCore, RngError};
        struct Source {
            asked: alloc::vec::Vec<usize>,
            fails_at: usize,
        }
        impl RngCore for Source {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                self.asked.push(dest.len());
                if self.asked.len() == self.fails_at {
                    return Err(RngError::Os(5));
                }
                dest.fill(7);
                Ok(())
            }
        }
        impl CryptoRng for Source {}

        let key = rsa_test_key_a();
        let failed = Err(Error::Entropy(RngError::Os(5)));
        for (salt, fails_at, asked, expected) in [
            (223, 0, &[][..], Err(Error::MessageTooLong)),
            (222, 1, &[222], failed),
            (222, 2, &[222, 16], failed),
            (222, 0, &[222, 16], Ok(256)),
            (0, 1, &[0], failed),
            (0, 0, &[0, 16], Ok(256)),
        ] {
            let mut source = Source {
                asked: alloc::vec::Vec::new(),
                fails_at,
            };
            let signed = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(salt))
                .sign(&key, b"m", &mut source)
                .map(|signature| signature.len());
            assert_eq!(signed, expected, "{salt} {fails_at}");
            assert_eq!(source.asked, asked, "{salt} {fails_at}");
        }
    }

    /// The question and the signature agree, at the last salt that fits and the next one.
    #[test]
    fn a_given_salt_is_signed_with_if_it_fits() {
        type Scheme = PssSpec<Mgf1Scheme<Sha256>>;
        let key = rsa_test_key_a();
        for len in [0, 20, 32, 222, 223, 300] {
            let spec = Scheme::new(PssSalt::Exact(len));
            assert_eq!(spec.fits(key.public_key()), len <= 222, "{len}");
            let salt: alloc::vec::Vec<u8> = (0..=255).cycle().take(len).collect();
            let signed = Scheme::sign_with_salt(&key, b"m", &salt);
            if len > 222 {
                assert_eq!(signed, Err(Error::MessageTooLong));
                continue;
            }
            let signature = signed.unwrap();
            assert_eq!(
                Scheme::sign_with_salt(&key, b"m", &salt),
                Ok(signature.clone())
            );
            assert_eq!(spec.verify(key.public_key(), b"m", &signature), Ok(()));
            // It is what `sign` makes of the same salt.
            let mut source = Given(&salt);
            assert_eq!(spec.sign(&key, b"m", &mut source), Ok(signature));
        }
        assert!(!Scheme::new(PssSalt::Exact(usize::MAX)).fits(key.public_key()));

        /// Gives the salt first and anything after it.
        struct Given<'a>(&'a [u8]);
        impl crate::rng::RngCore for Given<'_> {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
                match core::mem::take(&mut self.0) {
                    [] => dest.fill(7),
                    salt => dest.copy_from_slice(salt),
                }
                Ok(())
            }
        }
        impl crate::rng::CryptoRng for Given<'_> {}
    }

    /// A PSS encoding is one bit shorter than the modulus, which can cost it an octet.
    /// One of PKCS#1 v1.5 is as wide as the modulus.
    #[test]
    fn the_shortest_modulus_for_a_signature() {
        use crate::bignum::BoxedUint;
        use crate::hash::Sha512;
        use crate::rsa::{BoxedRsaPublicKey, RsaPolicy};
        let key = |bits: usize| {
            let mut n = alloc::vec![0u8; bits.div_ceil(8)];
            n[0] = 1 << ((bits - 1) % 8);
            *n.last_mut().unwrap() |= 1;
            let (n, e) = (BoxedUint::from_be_bytes(&n), BoxedUint::from_u64(65537));
            BoxedRsaPublicKey::try_new_with_policy(n, e, &RsaPolicy::LEGACY).unwrap()
        };
        type Fits = fn(&BoxedRsaPublicKey) -> bool;
        let cases: [(&str, usize, Fits); 6] = [
            ("PKCS#1 v1.5, SHA-1", 361, |key| key.fits_pkcs1v15::<Sha1>()),
            ("PKCS#1 v1.5, SHA-256", 489, |key| {
                key.fits_pkcs1v15::<Sha256>()
            }),
            ("PKCS#1 v1.5, SHA-512", 745, |key| {
                key.fits_pkcs1v15::<Sha512>()
            }),
            ("PSS, SHA-256", 522, |key| {
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).fits(key)
            }),
            ("PSS, SHA-256, no salt", 266, |key| {
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(0)).fits(key)
            }),
            ("PSS, SHAKE256", 1034, |key| {
                PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest).fits(key)
            }),
        ];
        for (name, shortest, fits) in cases {
            assert!(!fits(&key(shortest - 1)), "{name}");
            assert!(fits(&key(shortest)), "{name}");
        }
    }

    #[test]
    fn explicit_salt_len_roundtrip() {
        // SHA-256 output is 32; exercise sLen = 0, 32 (default) and 56.
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::fixed(b"rsa-pss-salt", b"nonce", &[]);
        for &slen in &[0usize, 32, 56] {
            let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen))
                .sign(&key, b"m", &mut r)
                .unwrap();
            // Auto-recovery accepts any salt length.
            PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(pk, b"m", &sig).unwrap();
            // Exact-length verify accepts only the matching length.
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen))
                .verify(pk, b"m", &sig)
                .unwrap();
            assert_eq!(
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen + 1)).verify(pk, b"m", &sig),
                Err(Error::Verification),
                "sLen={slen}: verify with wrong length must fail"
            );
        }
    }

    /// An oversized `salt_len` must be an error, never a panic. The bound
    /// checks used to be `em_len < h_len + s_len + 2` (sign) and
    /// `db_len < n + 1` (verify), both of which wrap for a `salt_len` near
    /// `usize::MAX` - the sign path then panicked slicing
    /// `em[db_len - s_len..]` and the verify path indexed `db[ps_len]` out of
    /// bounds. Both are reachable from caller-supplied parameters
    /// (`PssSalt::Exact`, X.509 `RSASSA-PSS-params`).
    #[test]
    fn oversized_salt_len_errors_instead_of_panicking() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::fixed(b"rsa-pss-huge-salt", b"nonce", &[]);
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        for &slen in &[usize::MAX, usize::MAX - 1, usize::MAX / 2, 1 << 40, 300] {
            assert_eq!(
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen)).sign(&key, b"m", &mut r),
                Err(Error::MessageTooLong),
                "sign with sLen={slen}"
            );
            assert_eq!(
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen)).verify(pk, b"m", &sig),
                Err(Error::Verification),
                "verify with sLen={slen}"
            );
        }
    }

    #[test]
    fn strict_verify_rejects_nonstandard_salt() {
        // A signature made with sLen != hLen must be rejected by the strict
        // digest-length profile used in TLS 1.3, but
        // accepted under salt recovery.
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = HmacDrbg::<Sha256>::fixed(b"rsa-pss-strict", b"nonce", &[]);
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(16))
            .sign(&key, b"m", &mut r)
            .unwrap();
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(pk, b"m", &sig),
            Err(Error::Verification),
            "strict verify must reject sLen=16 (!= 32)"
        );
        PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(pk, b"m", &sig).unwrap();

        // Conversely, the strict default still accepts a default (sLen=hLen)
        // signature, and any_salt agrees.
        let sig_std = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", &sig_std)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(pk, b"m", &sig_std).unwrap();
    }
}
