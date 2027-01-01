//! Parameterized RSA-PSS signatures.
use super::{PssHasher, RsaPrivateKey, RsaPublicKey, emsa};
use crate::hash::HashId;
use crate::rng::CryptoRng;
use alloc::vec::Vec;
use core::marker::PhantomData;

/// The exact salt length in a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactSalt;
/// A key's minimum salt length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinimumSalt;
/// The digest roles in an MGF1 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PssDigests {
    pub message: HashId,
    pub mask: HashId,
}

/// Supported RSASSA-PSS parameters. RFC 4055 fixes the trailer to 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PssParams<S = ExactSalt> {
    hash: HashId,
    mgf1_hash: HashId,
    salt_len: u32,
    role: PhantomData<S>,
}
impl PssParams {
    /// A signature with these exact parameters.
    pub const fn new(digests: PssDigests, salt_len: u32) -> Self {
        Self {
            hash: digests.message,
            mgf1_hash: digests.mask,
            salt_len,
            role: PhantomData,
        }
    }
    /// Require these hashes and at least this salt length on a key.
    pub const fn minimum(self) -> PssParams<MinimumSalt> {
        PssParams {
            hash: self.hash,
            mgf1_hash: self.mgf1_hash,
            salt_len: self.salt_len,
            role: PhantomData,
        }
    }
    /// The TLS 1.3 / X.509 profile for `hash`: MGF1 with the same digest and
    /// a salt as long as the digest output.
    pub const fn for_hash(hash: HashId) -> Self {
        crate::with_digest!(hash, D => DigestPss::<D>::parameters())
    }
}
impl<S> PssParams<S> {
    /// Message digest.
    pub const fn hash(&self) -> HashId {
        self.hash
    }
    /// MGF1 digest.
    pub const fn mgf1_hash(&self) -> HashId {
        self.mgf1_hash
    }
    /// Salt length in octets, exact for a signature and a lower bound for a key.
    pub const fn salt_len(&self) -> usize {
        const { assert!(usize::BITS >= u32::BITS) };
        self.salt_len as usize
    }
}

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

/// PSS with the same digest for the message and MGF1, and one digest of salt.
pub struct DigestPss<D>(PhantomData<D>);

impl<D: crate::hash::IdentifiedDigest> DigestPss<D> {
    /// The executable scheme.
    pub const SPEC: PssSpec<super::Mgf1Scheme<D>> = PssSpec::new(PssSalt::Digest);

    /// The parameters to advertise or check for this operation.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the assertion checks the cast in const contexts too"
    )]
    pub const fn parameters() -> PssParams {
        PssParams::new(
            crate::rsa::PssDigests {
                message: D::ID,
                mask: D::ID,
            },
            {
                assert!(Self::SPEC.salt_len() <= u32::MAX as usize);
                Self::SPEC.salt_len() as u32
            },
        )
    }

    /// Sign with one digest of salt supplied by the signer.
    pub fn sign_with_salt(
        key: &RsaPrivateKey,
        msg: &[u8],
        salt: &D::Output,
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>, crate::rsa::SignError> {
        PssSpec::<super::Mgf1Scheme<D>>::sign_with_salt(key, msg, salt.as_ref(), rng)
    }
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
    /// Signing with a shorter one is [`crate::rsa::SignError::PssCapacity`]. Whether that length
    /// is safe is another question.
    pub fn fits(&self, key: &RsaPublicKey) -> bool {
        emsa::PssLayout::new::<S>(em_bits(key), emsa::SaltMode::Exact(self.salt_len())).is_some()
    }

    pub(crate) fn capacity(&self, key: &RsaPublicKey) -> Result<(), crate::rsa::SignError> {
        self.fits(key)
            .then_some(())
            .ok_or_else(|| emsa::pss_capacity::<S>(em_bits(key), self.salt_len()))
    }

    /// Sign with a fresh salt. Any-length recovery is verification-only.
    ///
    /// `rng` also blinds the private operation, so it has to be unpredictable:
    ///
    /// ```compile_fail,E0277
    /// use straumr_crypto::{hash::Sha256, rng::RngCore, rsa::*};
    /// fn sign(key: &RsaPrivateKey, unmarked: &mut impl RngCore) {
    ///     let _ = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).sign(key, b"m", unmarked);
    /// }
    /// ```
    pub fn sign(
        &self,
        key: &RsaPrivateKey,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>, crate::rsa::SignError> {
        let em = emsa::pss_encode::<S>(msg, em_bits(&key.public), self.salt_len(), |salt| {
            rng.try_fill_bytes(salt)
                .map_err(crate::rsa::SignError::Entropy)
        })?;
        key.sign_encoded(em, rng)
    }

    /// Sign with this very salt, for signatures that have to come out the same every
    /// time. The salt is no secret, since whoever verifies the signature reads it there,
    /// and `verify` needs its length.
    ///
    /// `rng` blinds the private operation and has no part in the signature. It has to be
    /// unpredictable, so do not give it what the salt was derived from.
    ///
    /// # Errors
    /// * [`crate::rsa::SignError::PssCapacity`] if the modulus has no room for a salt of this length.
    ///   Nothing is drawn then.
    /// * [`crate::rsa::SignError::Entropy`] if `rng` fails.
    /// * [`crate::rsa::SignError::BlindingExhausted`] if no usable blinder was found.
    /// * [`crate::rsa::SignError::SelfCheck`] if the result fails its check with the public key, and so
    ///   does that of a second computation.
    pub fn sign_with_salt(
        key: &RsaPrivateKey,
        msg: &[u8],
        salt: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>, crate::rsa::SignError> {
        let em = emsa::pss_encode::<S>(msg, em_bits(&key.public), salt.len(), |place| {
            place.copy_from_slice(salt);
            Ok(())
        })?;
        key.sign_encoded(em, rng)
    }

    /// Verify the message with the configured hash, mask and salt policy.
    pub fn verify(
        &self,
        key: &RsaPublicKey,
        msg: &[u8],
        sig: crate::signature::Signature<'_>,
    ) -> Result<(), crate::rsa::VerifyError> {
        Self::check(key, msg, sig, emsa::SaltMode::Exact(self.salt_len()))
    }

    /// Verify while recovering the salt length from the encoding.
    ///
    /// ```compile_fail,E0599
    /// use straumr_crypto::{hash::Sha256, rsa::*};
    /// let _ = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Any);
    /// ```
    pub fn verify_any_salt(
        key: &RsaPublicKey,
        msg: &[u8],
        sig: crate::signature::Signature<'_>,
    ) -> Result<(), crate::rsa::VerifyError> {
        Self::check(key, msg, sig, emsa::SaltMode::Recover)
    }

    /// RSASSA-PSS-VERIFY (RFC 8017 §8.1.2), for a salt of `salt_len` octets or, without
    /// one, for that which the encoding has.
    fn check(
        key: &RsaPublicKey,
        msg: &[u8],
        sig: crate::signature::Signature<'_>,
        mode: emsa::SaltMode,
    ) -> Result<(), crate::rsa::VerifyError> {
        let em_bits = em_bits(key);

        let layout = emsa::PssLayout::new::<S>(em_bits, mode)
            .ok_or(crate::rsa::VerifyError::Verification)?;
        let m = key.recover(sig.0)?;
        let em_len = layout.width;
        // With modBits ≡ 1 mod 8 the encoded message is one octet shorter than the
        // modulus, and a value below the modulus can need that octet.
        if m.bit_len() > 8 * em_len {
            return Err(crate::rsa::VerifyError::Verification);
        }
        emsa::pss_verify::<S>(
            msg,
            &mut m
                .to_be_bytes(em_len)
                .map_err(|_| crate::rsa::VerifyError::Verification)?,
            layout,
        )
    }
}

/// The length in bits of a message encoded for `key`, one less than that of the modulus.
fn em_bits(key: &RsaPublicKey) -> usize {
    key.modulus_bits() as usize - 1
}

// The tests run on the embedded test keys, parsed from PEM fixtures.
#[cfg(test)]
mod tests {
    use crate::hash::{Sha1, Sha256, Sha384, Shake128, Shake256};
    use crate::rsa::{Mgf1Scheme, PssSalt, PssSpec, ShakeScheme};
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
        let mut r = crate::test_util::drbg(b"rsa-pss-shake", b"nonce");

        let sig = PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        assert_eq!(sig.len(), 256);
        PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();
        PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(32))
            .verify(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();
        PssSpec::<ShakeScheme<Shake128>>::verify_any_salt(
            pk,
            b"m",
            crate::signature::Signature(&sig),
        )
        .unwrap();
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(
                pk,
                b"other",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::verify_any_salt(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(20)).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        // SHAKE128-as-XOF is not SHA3-256 + MGF1-SHA3-256.
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_256>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_256>>::verify_any_salt(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );

        let sig = PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Exact(64))
            .verify(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::verify_any_salt(
            pk,
            b"m",
            crate::signature::Signature(&sig),
        )
        .unwrap();
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_512>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );

        for &slen in &[0usize, 20, 64] {
            let sig = PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen))
                .sign(&key, b"m", &mut r)
                .unwrap();
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen))
                .verify(pk, b"m", crate::signature::Signature(&sig))
                .unwrap();
            PssSpec::<ShakeScheme<Shake128>>::verify_any_salt(
                pk,
                b"m",
                crate::signature::Signature(&sig),
            )
            .unwrap();
            assert_eq!(
                PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen + 1)).verify(
                    pk,
                    b"m",
                    crate::signature::Signature(&sig)
                ),
                Err(crate::rsa::VerifyError::Verification)
            );
            if slen != 32 {
                assert_eq!(
                    PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(
                        pk,
                        b"m",
                        crate::signature::Signature(&sig)
                    ),
                    Err(crate::rsa::VerifyError::Verification)
                );
            }
        }
        // Oversized salt lengths are errors, never panics (as for MGF1).
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Exact(usize::MAX))
                .sign(&key, b"m", &mut r),
            Err(crate::rsa::SignError::PssCapacity {
                available: 256,
                digest: 64,
                salt: usize::MAX
            })
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Exact(usize::MAX)).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
    }

    /// Explicit and default MGF1 digests agree for the same salt.
    #[test]
    fn mgf_with_equal_digests_matches_default() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let drbg = || crate::test_util::drbg(b"rsa-pss-mgf-eq", b"nonce");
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
            .verify(pk, b"m", crate::signature::Signature(&a))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Exact(20))
            .verify(pk, b"m", crate::signature::Signature(&a))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(pk, b"m", crate::signature::Signature(&a))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::verify_any_salt(
            pk,
            b"m",
            crate::signature::Signature(&a),
        )
        .unwrap();
        let std = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut drbg())
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&std))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&std))
            .unwrap();
    }

    /// A `<SHA-256, MGF1-SHA-1>` signature (the OpenSSL / Wycheproof
    /// `sha256_mgf1sha1` profile) verifies under exactly that pair: the
    /// single-digest verifier and every other pairing must reject it.
    #[test]
    fn distinct_mgf_hash_binds_both_digests() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = crate::test_util::drbg(b"rsa-pss-mgf-sha1", b"nonce");
        let sig = PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(32))
            .verify(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::verify_any_salt(
            pk,
            b"m",
            crate::signature::Signature(&sig),
        )
        .unwrap();
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest).verify(
                pk,
                b"other",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha1>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha384>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha1, Sha256>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha256>>::verify_any_salt(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        // The salt length still follows the message hash `D`, not `M`.
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(20)).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
    }

    #[test]
    fn sign_verify_roundtrip() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = crate::test_util::drbg(b"rsa-pss", b"nonce");

        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"pss message", &mut r)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"pss message", crate::signature::Signature(&sig))
            .unwrap();

        // Wrong message fails.
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(
                pk,
                b"other",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
        // Tampered signature fails.
        let mut bad = sig.clone();
        bad[20] ^= 1;
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(
                pk,
                b"pss message",
                crate::signature::Signature(&bad)
            ),
            Err(crate::rsa::VerifyError::Verification)
        );
    }

    #[test]
    fn pss_is_randomized() {
        // Two signatures over the same message differ (random salt).
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut r = crate::test_util::drbg(b"rsa-pss-rand", b"nonce");
        let a = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        let b = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        assert_ne!(a, b);
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&a))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&b))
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
                    return Err(RngError::Entropy(straumr_base::entropy::EntropyError::Os(
                        5,
                    )));
                }
                dest.fill(7);
                Ok(())
            }
        }
        impl CryptoRng for Source {}

        let key = rsa_test_key_a();
        let failed = Err(crate::rsa::SignError::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Os(5),
        )));
        for (salt, fails_at, asked, expected) in [
            (
                223,
                0,
                &[][..],
                Err(crate::rsa::SignError::PssCapacity {
                    available: 256,
                    digest: 32,
                    salt: 223,
                }),
            ),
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
            let mut rng = crate::test_util::drbg(b"rsa-pss-given", b"nonce");
            let signed = Scheme::sign_with_salt(&key, b"m", &salt, &mut rng);
            if len > 222 {
                assert!(
                    alloc::format!("{}", signed.as_ref().unwrap_err()).contains("PSS encoding")
                );
                assert_eq!(
                    signed,
                    Err(crate::rsa::SignError::PssCapacity {
                        available: 256,
                        digest: 32,
                        salt: len
                    })
                );
                continue;
            }
            let signature = signed.unwrap();
            assert_eq!(
                Scheme::sign_with_salt(&key, b"m", &salt, &mut rng),
                Ok(signature.clone())
            );
            assert_eq!(
                spec.verify(
                    key.public_key(),
                    b"m",
                    crate::signature::Signature(&signature)
                ),
                Ok(())
            );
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
        use crate::rsa::{ModulusSizes, RsaPublicKey};
        let key = |bits: usize| {
            let mut n = alloc::vec![0u8; bits.div_ceil(8)];
            n[0] = 1 << ((bits - 1) % 8);
            *n.last_mut().unwrap() |= 1;
            let (n, e) = (BoxedUint::from_be_bytes(&n), BoxedUint::from_u64(65537));
            RsaPublicKey::try_new_with_sizes(n, e, ModulusSizes::SUPPORTED).unwrap()
        };
        type Fits = fn(&RsaPublicKey) -> bool;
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
        let mut r = crate::test_util::drbg(b"rsa-pss-salt", b"nonce");
        for &slen in &[0usize, 32, 56] {
            let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen))
                .sign(&key, b"m", &mut r)
                .unwrap();
            // Auto-recovery accepts any salt length.
            PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(
                pk,
                b"m",
                crate::signature::Signature(&sig),
            )
            .unwrap();
            // Exact-length verify accepts only the matching length.
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen))
                .verify(pk, b"m", crate::signature::Signature(&sig))
                .unwrap();
            assert_eq!(
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen + 1)).verify(
                    pk,
                    b"m",
                    crate::signature::Signature(&sig)
                ),
                Err(crate::rsa::VerifyError::Verification),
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
        let mut r = crate::test_util::drbg(b"rsa-pss-huge-salt", b"nonce");
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        for &slen in &[usize::MAX, usize::MAX - 1, usize::MAX / 2, 1 << 40, 300] {
            assert_eq!(
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen)).sign(&key, b"m", &mut r),
                Err(crate::rsa::SignError::PssCapacity {
                    available: 256,
                    digest: 32,
                    salt: slen
                }),
                "sign with sLen={slen}"
            );
            assert_eq!(
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen)).verify(
                    pk,
                    b"m",
                    crate::signature::Signature(&sig)
                ),
                Err(crate::rsa::VerifyError::Verification),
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
        let mut r = crate::test_util::drbg(b"rsa-pss-strict", b"nonce");
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(16))
            .sign(&key, b"m", &mut r)
            .unwrap();
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(
                pk,
                b"m",
                crate::signature::Signature(&sig)
            ),
            Err(crate::rsa::VerifyError::Verification),
            "strict verify must reject sLen=16 (!= 32)"
        );
        PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(pk, b"m", crate::signature::Signature(&sig))
            .unwrap();

        // Conversely, the strict default still accepts a default (sLen=hLen)
        // signature, and any_salt agrees.
        let sig_std = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(pk, b"m", crate::signature::Signature(&sig_std))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::verify_any_salt(
            pk,
            b"m",
            crate::signature::Signature(&sig_std),
        )
        .unwrap();
    }
}
