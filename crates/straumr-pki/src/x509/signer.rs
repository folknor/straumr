//! A signing key for issuing certificates and certification requests - RSA
//! (PKCS#1 v1.5 or PSS), ECDSA or pure ML-DSA.

use super::Error;
use alloc::vec::Vec;
#[cfg(any(test, feature = "test-support"))]
use straumr_base::entropy::OsRng;
use straumr_crypto::ec::EcdsaPrivateKey;
use straumr_crypto::hash::HashId;
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey, PssRestriction};
use straumr_crypto::rng::CryptoRng;
use straumr_crypto::signature::{SelfCheck, SignError, SignatureAlgorithm};
#[cfg(test)]
use straumr_crypto::{
    algorithm_oid,
    hash::{Digest, Sha256},
    rng::RngCore,
};

use straumr_crypto::rsa::RsaPrivateKey;

/// Issuance (including external signers) supports a subset of the
/// algorithms accepted for inspection and verification.
pub(crate) fn check_issuance(algorithm: SignatureAlgorithm) -> Result<(), Error> {
    use SignatureAlgorithm::*;
    match algorithm {
        RsaPkcs1(_) | Ecdsa(_) | MlDsa(_) => Ok(()),
        Pss(p) if algorithm == SignatureAlgorithm::rsa_pss(p.hash()) => Ok(()),
        Pss(_) | Pkcs1Sha1 | PssShake128 | PssShake256 => Err(Error::UnsupportedAlgorithm),
    }
}

/// A certificate/CSR signing key.
///
/// RSA signs with PKCS#1 v1.5 over SHA-256 (`sha256WithRSAEncryption`) or,
/// as [`RsaPss`](Self::RsaPss), RSASSA-PSS over the named SHA-2 digest
/// (`id-RSASSA-PSS` with explicit `RSASSA-PSS-params`, RFC 4055); ECDSA
/// signs `ecdsa-with-SHAxxx` with the hash matched to the curve (P-256 →
/// SHA-256, P-384 → SHA-384, P-521 → SHA-512).
///
/// RSA and ECDSA issuance is deterministic. ECDSA derives its nonce per
/// RFC 6979 and PSS derives its public salt from the modulus and message.
/// ML-DSA mixes fresh randomness into each signature, and RSA blinds its computation with
/// some, which the signature does not show. If that draw fails, it is [`Error::Entropy`].
///
/// What issues in one step draws from the system. To have a source of your own instead,
/// prepare the document for the [`algorithm`](Self::algorithm) of the signer and sign it
/// with [`sign_with_rng`](Self::sign_with_rng). A request has functions that take the source,
/// such as [`create_with_rng`](super::CertificationRequest::create_with_rng).
///
/// ```
/// use straumr_base::entropy::EntropySource;
/// use straumr_crypto::ec::{EcdsaPrivateKey, CurveId};
/// use straumr_pki::issue::{IssueError, Issuer, Profile};
/// use straumr_pki::x509::{CertSigner, Certificate, DeclaredRole, DistinguishedName, Error, Validity};
///
/// fn root(mut source: &dyn EntropySource, validity: &Validity) -> Result<Certificate, IssueError> {
///     let key = EcdsaPrivateKey::try_generate(CurveId::P384, &mut source)
///         .map_err(Error::from)?;
///     let signer = CertSigner::Ecdsa(&key);
///     let name = DistinguishedName::common_name("My root");
///     let prepared = Issuer::prepare_self_signed(&signer,
///         Profile::new(&name,&signer.public_key(),validity,1,DeclaredRole::Ca {path_len:None}))?;
///     prepared.sign_with_rng(&signer, &mut source)
/// }
/// # let hour = Validity::new(
/// #     straumr_pki::x509::Time::from_unix(straumr_base::time::UnixSecond::new(0)), straumr_pki::x509::Time::from_unix(straumr_base::time::UnixSecond::new(3600))).unwrap();
/// # assert!(root(&straumr_base::entropy::OsRng, &hour).is_ok());
/// ```
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum CertSigner<'a> {
    /// An RSA signing key, signing PKCS#1 v1.5 over SHA-256; the subject
    /// key it certifies for itself is `rsaEncryption`.
    Rsa(&'a RsaPrivateKey),
    /// An RSA signing key used as a PSS-restricted CA key (RFC 4055): signs
    /// RSASSA-PSS with the named digest, MGF1 over the same digest and a
    /// salt as long as the digest ([`PssParams::for_hash`]) under
    /// `id-RSASSA-PSS` with those `RSASSA-PSS-params` written into the
    /// signature `AlgorithmIdentifier`, and [`public_key`](Self::public_key)
    /// is an [`AnyPublicKey::RsaPss`] with the same parameters. In the
    /// public key the salt length is a minimum ([`PssRestriction::permits_params`]).
    /// The digest, MGF1 digest and trailer field must match exactly. A
    /// self-signed CA built from it refuses PKCS#1 v1.5.
    ///
    /// [`PssParams::for_hash`]: straumr_crypto::rsa::PssParams::for_hash
    RsaPss(&'a RsaPrivateKey, HashId),
    /// An ECDSA signing key.
    Ecdsa(&'a EcdsaPrivateKey),
    /// An ML-DSA signing key with its own parameter set.
    MlDsa(&'a straumr_crypto::mldsa::MlDsaPrivateKey),
}

/// Borrows a key to issue certificates, CRLs and OCSP responses with, e.g. via
/// [`crate::issue::Issuer::self_signed`].
///
/// The kinds that sign (RSA, ECDSA, ML-DSA) map directly. X25519 agrees on keys and signs
/// nothing, which is [`Error::NotSigningKey`].
impl<'a> TryFrom<&'a AnyPrivateKey> for CertSigner<'a> {
    type Error = Error;

    fn try_from(key: &'a AnyPrivateKey) -> Result<Self, Error> {
        use straumr_crypto::keys::SigningKeyRef;
        Ok(match key.signing_key().ok_or(Error::NotSigningKey)? {
            SigningKeyRef::Rsa(k) => Self::Rsa(k),
            SigningKeyRef::Ecdsa(k) => Self::Ecdsa(k),
            SigningKeyRef::MlDsa(k) => Self::MlDsa(k),
        })
    }
}

impl CertSigner<'_> {
    const PKCS1_HASH: HashId = HashId::Sha256;

    /// The algorithm that this signs with, to [`prepare`](crate::issue::Issuer::prepare) a
    /// document for [`sign_with_rng`](Self::sign_with_rng).
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Rsa(_) => SignatureAlgorithm::RsaPkcs1(Self::PKCS1_HASH),
            Self::RsaPss(_, hash) => SignatureAlgorithm::rsa_pss(*hash),
            Self::MlDsa(k) => SignatureAlgorithm::MlDsa(k.parameter_set()),
            Self::Ecdsa(k) => SignatureAlgorithm::Ecdsa(k.curve().natural_hash()),
        }
    }

    /// The DER AlgorithmIdentifier for the signature.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn algorithm_identifier(&self) -> Vec<u8> {
        self.algorithm().algorithm_identifier()
    }

    /// Signs `tbs` with the system's randomness, returning the bytes for the signature
    /// BIT STRING.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn sign(&self, tbs: &[u8]) -> Result<Vec<u8>, Error> {
        // system source: `sign_with_rng` takes another
        self.sign_with_rng(tbs, &mut OsRng)
    }

    /// Signs the `tbs` of a prepared document, for its `finish`. The document has to be
    /// prepared for the [`algorithm`](Self::algorithm) of this very signer.
    ///
    /// ML-DSA mixes what it draws from `rng` into the signature, RSA only blinds the
    /// computation with it, and ECDSA draws nothing.
    ///
    /// # Errors
    /// [`Error::Entropy`] if `rng` fails, whatever kind of key asked it.
    pub fn sign_with_rng(&self, tbs: &[u8], rng: &mut impl CryptoRng) -> Result<Vec<u8>, Error> {
        self.sign_as(self.algorithm(), tbs, rng)
    }

    pub(crate) fn sign_as(
        &self,
        algorithm: SignatureAlgorithm,
        tbs: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>, Error> {
        use straumr_crypto::keys::SigningKeyRef;
        if algorithm != self.algorithm() {
            return Err(Error::KeyMismatch);
        }
        let key = match self {
            Self::Rsa(k) | Self::RsaPss(k, _) => SigningKeyRef::Rsa(k),
            Self::Ecdsa(k) => SigningKeyRef::Ecdsa(k),
            Self::MlDsa(k) => SigningKeyRef::MlDsa(k),
        };
        algorithm
            .with_signer(key)
            .map_err(|e| match e {
                straumr_crypto::signature::KeyMismatch::NoRoom(cause) => Error::RsaSigning(cause),
                _ => Error::KeyMismatch,
            })?
            .issue(tbs, rng, SelfCheck::PrivateOperation)
            .map_err(|e| match e {
                SignError::Entropy(e) => Error::Entropy(e),
                SignError::Ecdsa(e) => Error::EcdsaSigning(e),
                SignError::Rsa(e) => Error::RsaSigning(e),
                SignError::MlDsa(e) => Error::MlDsaSigning(e),
                SignError::Unsupported => Error::UnsupportedAlgorithm,
            })
    }

    /// The signer's own public key - the subject key when self-signing.
    pub fn public_key(&self) -> AnyPublicKey {
        use straumr_crypto::keys::SigningKeyRef;
        match self {
            Self::Rsa(k) => SigningKeyRef::Rsa(k),
            Self::Ecdsa(k) => SigningKeyRef::Ecdsa(k),
            Self::MlDsa(k) => SigningKeyRef::MlDsa(k),
            Self::RsaPss(k, hash) => {
                return AnyPublicKey::RsaPss(
                    k.public_key().clone(),
                    PssRestriction::for_hash(*hash),
                );
            }
        }
        .public_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::SignatureAlgorithmIdentifier;
    use straumr_crypto::ec::CurveId;

    #[test]
    fn a_failed_private_operation_cannot_issue_a_signature() {
        let key = straumr_test_crypto::rsa_key_with_a_composite_factor();
        assert!(matches!(
            CertSigner::Rsa(&key).sign(b"certificate"),
            Err(Error::RsaSigning(_))
        ));
    }

    /// Whoever issues the same certificate twice gets the same bytes, also from
    /// another version of this crate. So the signatures are held to their digests.
    #[test]
    fn pss_issuance_gives_the_signatures_it_always_gave() {
        let key = straumr_test_crypto::rsa_test_key_a();
        let digests = [HashId::Sha256, HashId::Sha384, HashId::Sha512].map(|hash| {
            let signature = CertSigner::RsaPss(&key, hash).sign(b"certificate").unwrap();
            let digest = Sha256::digest(&signature);
            let hex = digest.iter().map(|byte| alloc::format!("{byte:02x}"));
            hex.collect::<alloc::string::String>()
        });
        assert_eq!(
            digests,
            [
                "a24765154c3d52d0b1b1f7e0e2f89b165aec589a292c0220be600299ad81933b",
                "28497748a95a9567fdfb57a907bc01abb7c845ef65d2e013b03b98c9bef3a45f",
                "9e44f9143109c3112a88e9c0799e4ca46fc65a99d198c03c04c97654da03b7a9",
            ]
        );
    }

    /// The source that is handed in governs every kind of key. The signature of a kind
    /// that draws nothing for it is the same whatever the source gives.
    #[test]
    fn a_signer_draws_from_the_given_source_alone() {
        use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
        use straumr_crypto::rng::RngError;
        struct Source(Option<u8>, usize);
        impl CryptoRng for Source {}
        impl RngCore for Source {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                self.1 += 1;
                dest.fill(self.0.ok_or(RngError::Entropy(
                    straumr_base::entropy::EntropyError::Os(5),
                ))?);
                Ok(())
            }
        }
        let rsa = straumr_test_crypto::rsa_test_key_a();
        let ec = straumr_test_crypto::p384_key(b"source");
        let ml = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[7; 32]);
        use crate::issue::fixtures::{CrlFixture, ResponseData};
        use crate::x509::{Certificate, CertificationRequest, CrlError, DistinguishedName};
        let name = DistinguishedName::common_name("source");
        let validity = crate::test_dates::validity();
        let signer = CertSigner::Rsa(&rsa);
        let other = CertSigner::Ecdsa(&ec);
        let algorithm = signer.algorithm();
        let public = signer.public_key();
        let certificate = || {
            Certificate::fixture_tbs(
                algorithm,
                &name,
                Ok(crate::issue::Profile::from_extensions(
                    &name,
                    &public,
                    &validity,
                    1,
                    &[],
                )),
            )
            .unwrap()
        };
        let issuer = certificate()
            .sign_with_rng(&signer, &mut Source(Some(5), 0))
            .unwrap();
        for (key, expected, draws) in [
            (&other, Error::KeyMismatch, 0),
            (
                &signer,
                Error::Entropy(RngError::Entropy(straumr_base::entropy::EntropyError::Os(
                    5,
                ))),
                1,
            ),
        ] {
            let mut dry = Source(None, 0);
            assert_eq!(
                certificate().sign_with_rng(key, &mut dry).err(),
                Some(expected.clone())
            );
            assert_eq!(
                CertificationRequest::prepare(algorithm, &name, &public, &[])
                    .unwrap()
                    .sign_with_rng(key, &mut dry)
                    .err(),
                Some(expected.clone())
            );
            assert_eq!(
                ResponseData::good(&issuer, &issuer, validity.not_before(), None)
                    .unwrap()
                    .prepare(algorithm)
                    .unwrap()
                    .sign_with_rng(key, &mut dry)
                    .err(),
                Some(expected.clone())
            );
            assert_eq!(
                CrlFixture::new(&name, 1.into(), validity.not_before(), validity.not_after())
                    .unwrap()
                    .prepare(
                        algorithm,
                        &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap()
                    )
                    .unwrap()
                    .sign_with_rng(key, &mut dry)
                    .err(),
                Some(CrlError::from(expected))
            );
            assert_eq!(dry.1, 4 * draws);
        }
        for (signer, draws, repeats) in [
            (CertSigner::Rsa(&rsa), 1, true),
            (CertSigner::RsaPss(&rsa, HashId::Sha256), 1, true),
            (CertSigner::RsaPss(&rsa, HashId::Sha384), 1, true),
            (CertSigner::RsaPss(&rsa, HashId::Sha512), 1, true),
            (CertSigner::MlDsa(&ml), 1, false),
            (CertSigner::Ecdsa(&ec), 0, true),
        ] {
            let algorithm = signer.algorithm();
            let mut dry = Source(None, 0);
            let refused = signer.sign_with_rng(b"document", &mut dry);
            assert_eq!(dry.1, draws, "{algorithm:?}");
            let failed = (draws > 0).then_some(Error::Entropy(RngError::Entropy(
                straumr_base::entropy::EntropyError::Os(5),
            )));
            assert_eq!(refused.err(), failed, "{algorithm:?}");

            let [one, other] = [1, 2].map(|byte| {
                let mut source = Source(Some(byte), 0);
                let signature = signer.sign_with_rng(b"document", &mut source).unwrap();
                assert_eq!(source.1, draws, "{algorithm:?}");
                signature
            });
            assert_eq!(one == other, repeats, "{algorithm:?}");
            assert_eq!(one == signer.sign(b"document").unwrap(), repeats);

            let der = algorithm.algorithm_identifier();
            assert_eq!(der, signer.algorithm_identifier());
            let read = SignatureAlgorithmIdentifier::from_der(&der).unwrap();
            for signature in [one, other] {
                crate::signature_registry::verify(
                    &signer.public_key(),
                    &read,
                    b"document",
                    straumr_crypto::signature::Signature(&signature),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn pss_issuance_says_that_a_key_is_too_small() {
        let key = straumr_crypto::keys::PrivateKeyReadOptions::new()
            .rsa_sizes(straumr_crypto::rsa::ModulusSizes::SUPPORTED)
            .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
            .read_pem_as::<RsaPrivateKey>(straumr_test_support::pem::RSA_512)
            .unwrap();
        assert_eq!(
            CertSigner::RsaPss(&key, HashId::Sha256).sign(b"certificate"),
            Err(Error::RsaSigning(
                straumr_crypto::rsa::SignError::PssCapacity {
                    available: 64,
                    digest: 32,
                    salt: 32
                }
            ))
        );
    }

    #[test]
    fn ecdsa_signing_and_identifier_agree_on_every_curve() {
        for (curve, oid) in [
            (CurveId::P256, algorithm_oid::ECDSA_WITH_SHA256),
            (CurveId::P384, algorithm_oid::ECDSA_WITH_SHA384),
            (CurveId::P521, algorithm_oid::ECDSA_WITH_SHA512),
        ] {
            let key = EcdsaPrivateKey::from_bytes(curve, &[1]).unwrap();
            let signer = CertSigner::Ecdsa(&key);
            let der = signer.algorithm_identifier();
            let alg = SignatureAlgorithmIdentifier::from_der(&der).unwrap();
            assert_eq!(alg.oid(), oid);
            let signature = signer.sign(b"certificate").unwrap();
            let public = signer.public_key();
            crate::signature_registry::verify(
                &public,
                &alg,
                b"certificate",
                straumr_crypto::signature::Signature(&signature),
            )
            .unwrap();
        }
    }

    #[test]
    fn verification_profiles_do_not_expand_issuance() {
        use SignatureAlgorithm::*;
        use straumr_crypto::rsa::PssParams;
        for algorithm in [
            Pkcs1Sha1,
            PssShake128,
            PssShake256,
            Pss(PssParams::new(
                straumr_crypto::rsa::PssDigests {
                    message: HashId::Sha256,
                    mask: HashId::Sha384,
                },
                32,
            )),
            Pss(PssParams::new(
                straumr_crypto::rsa::PssDigests {
                    message: HashId::Sha256,
                    mask: HashId::Sha256,
                },
                0,
            )),
        ] {
            assert_eq!(check_issuance(algorithm), Err(Error::UnsupportedAlgorithm));
        }
    }
}
