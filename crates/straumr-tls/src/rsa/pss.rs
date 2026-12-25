//! Parameterized RSA-PSS signatures.
use super::private_op::{ambient_salt, salt_from};
use super::{BoxedRsaPrivateKey, BoxedRsaPublicKey, Error, PssHasher, emsa};
use crate::rng::{CryptoRng, RngCore};
use crate::zeroize::Zeroizing;
use alloc::{vec, vec::Vec};
use core::marker::PhantomData;

/// Salt policy for PSS. Only verification can recover a salt length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PssSalt {
    /// Require the message digest length.
    Digest,
    /// Require exactly this many octets.
    Exact(usize),
    /// Recover the salt from a valid encoding.
    Any,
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

    /// The required length, or None to recover it during verification.
    pub const fn salt_len(&self) -> Option<usize> {
        match self.salt {
            PssSalt::Digest => Some(S::H_LEN),
            PssSalt::Exact(len) => Some(len),
            PssSalt::Any => None,
        }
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
        self.sign_blinded(key, msg, rng, |rng| salt_from(rng).map_err(Error::Entropy))
    }

    /// [`sign`](Self::sign) with a source that anybody can compute, for signatures
    /// that have to come out the same every time. It makes the PSS salt alone. The
    /// private operation is blinded from the OS, as for `sign_pkcs1v15`.
    pub(crate) fn sign_with_public_salt(
        &self,
        key: &BoxedRsaPrivateKey,
        msg: &[u8],
        rng: &mut impl RngCore,
    ) -> Result<Vec<u8>, Error> {
        self.sign_blinded(key, msg, rng, |_| Ok(ambient_salt()))
    }

    fn sign_blinded<R: RngCore>(
        &self,
        key: &BoxedRsaPrivateKey,
        msg: &[u8],
        rng: &mut R,
        blind: impl FnOnce(&mut R) -> Result<Zeroizing<[u8; 16]>, Error>,
    ) -> Result<Vec<u8>, Error> {
        let len = self.salt_len().ok_or(Error::InvalidSaltPolicy)?;
        let mut out = vec![0; key.public.k];
        emsa::sign_pss_scheme::<S, _, _>(key, msg, len, rng, blind, &mut out)?;
        Ok(out)
    }

    /// Verify the message with the configured hash, mask and salt policy.
    pub fn verify(&self, key: &BoxedRsaPublicKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (mut em, mut db) = (vec![0; key.k], vec![0; key.k]);
        emsa::verify_pss_scheme::<S, _>(key, msg, sig, self.salt_len(), &mut em, &mut db)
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
            .verify(&pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(32))
            .verify(&pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Any)
            .verify(&pk, b"m", &sig)
            .unwrap();
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(&pk, b"other", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Any).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(20)).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        // SHAKE128-as-XOF is not SHA3-256 + MGF1-SHA3-256.
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_256>>::new(PssSalt::Digest)
                .verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_256>>::new(PssSalt::Any).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );

        let sig = PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .verify(&pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Exact(64))
            .verify(&pk, b"m", &sig)
            .unwrap();
        PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Any)
            .verify(&pk, b"m", &sig)
            .unwrap();
        assert_eq!(
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<crate::hash::Sha3_512>>::new(PssSalt::Digest)
                .verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );

        for &slen in &[0usize, 20, 64] {
            let sig = PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen))
                .sign(&key, b"m", &mut r)
                .unwrap();
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen))
                .verify(&pk, b"m", &sig)
                .unwrap();
            PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Any)
                .verify(&pk, b"m", &sig)
                .unwrap();
            assert_eq!(
                PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Exact(slen + 1))
                    .verify(&pk, b"m", &sig),
                Err(Error::Verification)
            );
            if slen != 32 {
                assert_eq!(
                    PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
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
                .verify(&pk, b"m", &sig),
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
            .verify(&pk, b"m", &a)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Exact(20))
            .verify(&pk, b"m", &a)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Any)
            .verify(&pk, b"m", &a)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Any)
            .verify(&pk, b"m", &a)
            .unwrap();
        let std = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut drbg())
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(&pk, b"m", &std)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Digest)
            .verify(&pk, b"m", &std)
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
            .verify(&pk, b"m", &sig)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(32))
            .verify(&pk, b"m", &sig)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Any)
            .verify(&pk, b"m", &sig)
            .unwrap();
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Digest).verify(&pk, b"other", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha1>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha384>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha1, Sha256>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha256>>::new(PssSalt::Any).verify(&pk, b"m", &sig),
            Err(Error::Verification)
        );
        // The salt length still follows the message hash `D`, not `M`.
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256, Sha1>>::new(PssSalt::Exact(20)).verify(&pk, b"m", &sig),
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
            .verify(&pk, b"pss message", &sig)
            .unwrap();

        // Wrong message fails.
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(&pk, b"other", &sig),
            Err(Error::Verification)
        );
        // Tampered signature fails.
        let mut bad = sig.clone();
        bad[20] ^= 1;
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(&pk, b"pss message", &bad),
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
            .verify(&pk, b"m", &a)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(&pk, b"m", &b)
            .unwrap();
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
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Any)
                .verify(&pk, b"m", &sig)
                .unwrap();
            // Exact-length verify accepts only the matching length.
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen))
                .verify(&pk, b"m", &sig)
                .unwrap();
            assert_eq!(
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen + 1))
                    .verify(&pk, b"m", &sig),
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
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(slen)).verify(&pk, b"m", &sig),
                Err(Error::Verification),
                "verify with sLen={slen}"
            );
        }
    }

    #[test]
    fn salt_recovery_cannot_sign() {
        let mut rng = HmacDrbg::<Sha256>::fixed(b"pss-verify-only", b"nonce", &[]);
        assert_eq!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Any).sign(
                &rsa_test_key_a(),
                b"message",
                &mut rng
            ),
            Err(Error::InvalidSaltPolicy)
        );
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
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).verify(&pk, b"m", &sig),
            Err(Error::Verification),
            "strict verify must reject sLen=16 (!= 32)"
        );
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Any)
            .verify(&pk, b"m", &sig)
            .unwrap();

        // Conversely, the strict default still accepts a default (sLen=hLen)
        // signature, and any_salt agrees.
        let sig_std = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"m", &mut r)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(&pk, b"m", &sig_std)
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Any)
            .verify(&pk, b"m", &sig_std)
            .unwrap();
    }
}
