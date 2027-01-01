//! JSON Web Signature support.
#[cfg(test)]
use crate::hash::Sha256;
use crate::keys::AnyPublicKey;
use crate::keys::{PrivateKeyError, PrivateKeyReadOptions};
use crate::rng::CryptoRng;
use crate::rsa::{Error, ModulusSizes, RsaPrivateKey, RsaPublicKey};
#[cfg(test)]
use crate::{
    hash::HashId,
    rsa::{Mgf1Scheme, PssSalt, PssSpec},
};
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;

use crate::signature::{SelfCheck, Signature, SignatureAlgorithm};

/// JOSE PS256 uses SHA-256, MGF1-SHA256 and a 32-byte salt.
fn ps256() -> SignatureAlgorithm {
    SignatureAlgorithm::rsa_pss(crate::hash::HashId::Sha256)
}

/// The keys for it, on both sides: RFC 7518 §3.5 demands 2048 bits.
// The ceiling is that of the parsers. What a peer of a connection may have for a key is
// decided elsewhere and does not govern tokens.
const SIZES: ModulusSizes = ModulusSizes::DEFAULT
    .at_least(2048)
    .expect("the default goes further");

/// JOSE PS256 signing with SHA-256, MGF1-SHA256 and a fresh 32-byte salt.
///
/// [`Ps256Verifier`] is the other side. The modulus has 2048 to 16384 bits. For
/// stricter limits read the key with [`ModulusSizes`] of your own and pass it to
/// [`new`](Self::new).
#[derive(Debug)]
pub struct Ps256Signer(RsaPrivateKey);

impl Ps256Signer {
    /// Signs with `key`, however it was read or made.
    ///
    /// Checks the size of the modulus and the public exponent. The private parts fit
    /// together in any [`RsaPrivateKey`], but nobody tests its factors for being
    /// prime. A signature that comes out wrong because of that is not returned:
    /// signing fails with [`crate::rsa::SignError::SelfCheck`].
    pub fn new(key: RsaPrivateKey) -> Result<Self, Error> {
        key.public_key().check(SIZES)?;
        Ok(Self(key))
    }

    /// Load an unencrypted PKCS#8 or PKCS#1 PEM key, the only private key in the text.
    /// PKCS#8 has to call it `rsaEncryption`, also for a certificate that names it
    /// `id-RSASSA-PSS`.
    pub fn from_pem(pem: &str) -> Result<Self, PrivateKeyError> {
        PrivateKeyReadOptions::new()
            .rsa_sizes(SIZES)
            .read_pem_as(pem)
            .map(Self)
    }
    /// Load unencrypted PKCS#8 DER, with a modulus of the same sizes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, PrivateKeyError> {
        PrivateKeyReadOptions::new()
            .rsa_sizes(SIZES)
            .read_der_as(der)
            .map(Self)
    }

    /// The public half. As an [`AnyPublicKey::Rsa`] it can be compared with the key of a
    /// certificate.
    pub fn public_key(&self) -> RsaPublicKey {
        self.0.public_key().clone()
    }

    /// Sign the original message bytes, e.g. the ASCII JWT signing input, with the
    /// system's randomness.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, crate::rsa::SignError> {
        // system source: `sign_with_rng` takes another
        self.sign_with_rng(message, &mut OsRng)
    }

    /// Signs with a caller-supplied cryptographic source for the PSS salt and the
    /// blinding of the private operation.
    pub fn sign_with_rng(
        &self,
        message: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>, crate::rsa::SignError> {
        ps256()
            .with_signer(crate::keys::SigningKeyRef::Rsa(&self.0))
            .map_err(|cause| match cause {
                crate::signature::KeyMismatch::NoRoom(error) => error,
                _ => unreachable!("unrestricted local RSA key"),
            })?
            .sign(message, Some(rng), SelfCheck::PrivateOperation)
            .map_err(|error| match error {
                crate::signature::SignError::Rsa(e) => e,
                crate::signature::SignError::Entropy(e) => crate::rsa::SignError::Entropy(e),
                _ => unreachable!("PS256 signer"),
            })
    }
}

/// Why a public key cannot verify PS256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierError {
    RsaRequired,
    PssRestriction,
    Rsa(Error),
}
impl core::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::RsaRequired => "an RSA key is required",
            Self::PssRestriction => "RSA-PSS key restrictions exclude PS256",
            Self::Rsa(_) => "the RSA public key cannot be used",
        })
    }
}
impl core::error::Error for VerifierError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Rsa(e) => Some(e),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for VerifierError {}
/// Verifies JOSE PS256 signatures, as [`Ps256Signer`] makes them, under one key.
#[derive(Clone, Debug)]
pub struct Ps256Verifier(crate::signature::Fitting<AnyPublicKey>);

impl Ps256Verifier {
    /// Verifies under `key`, such as that of a certificate. Whether to trust it, and for
    /// this use, is not looked at.
    ///
    /// # Errors
    /// * [`VerifierError::RsaRequired`] for other families.
    /// * [`VerifierError::PssRestriction`] for an
    ///   `id-RSASSA-PSS` key that is restricted to something other than PS256.
    /// * [`VerifierError::Rsa`] for a modulus outside 2048 to 16384 bits, or a public
    ///   exponent that is no good.
    pub fn new(key: AnyPublicKey) -> Result<Self, VerifierError> {
        use crate::signature::KeyMismatch;
        let fit_for_use = match &key {
            AnyPublicKey::Rsa(k) | AnyPublicKey::RsaPss(k, _) => k.check(SIZES),
            // Only RSA has a modulus. Fitting decides the key kind.
            AnyPublicKey::Ecdsa(_) | AnyPublicKey::MlDsa(_) | AnyPublicKey::X25519(_) => Ok(()),
        };
        let pair = ps256().with_owned_key(key).map_err(|cause| match cause {
            KeyMismatch::Kind | KeyMismatch::VerificationOnly => VerifierError::RsaRequired,
            KeyMismatch::Restriction => VerifierError::PssRestriction,
            KeyMismatch::NoRoom(_) => match fit_for_use {
                Err(error) => VerifierError::Rsa(error),
                Ok(()) => unreachable!("PS256 fits a 2048-bit modulus"),
            },
        })?;
        fit_for_use.map_err(VerifierError::Rsa)?;
        Ok(Self(pair))
    }

    /// Checks `signature` over the original message bytes. The salt has to have
    /// exactly 32 bytes (RFC 7518 §3.5).
    pub fn verify(
        &self,
        message: &[u8],
        signature: Signature<'_>,
    ) -> Result<(), crate::rsa::VerifyError> {
        self.0
            .borrowed()
            .verify(message, signature)
            .map_err(|error| match error {
                crate::signature::VerifyError::Rsa(e) => e,
                _ => unreachable!("PS256 key"),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::hash::Sha384;
    use crate::keys::PssRestriction;
    use crate::rsa::PssParams;
    use crate::test_util::{
        p384_key, rsa_key_with_a_composite_factor, rsa_test_key_a, rsa_test_key_b,
    };

    fn rng() -> impl CryptoRng {
        crate::test_util::drbg(b"jose", b"ps256")
    }

    #[test]
    fn ps256_signs_with_system_entropy_and_forwards_source_failure() {
        use crate::rng::RngError;
        struct Dry;
        impl CryptoRng for Dry {}
        impl crate::rng::RngCore for Dry {
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
                Err(RngError::Entropy(
                    straumr_base::entropy::EntropyError::Unavailable,
                ))
            }
        }
        let key = rsa_test_key_a();
        let verifier = Ps256Verifier::new(AnyPublicKey::Rsa(key.public_key().clone())).unwrap();
        let signer = Ps256Signer::new(key).unwrap();
        assert_eq!(
            signer.sign_with_rng(b"m", &mut Dry),
            Err(crate::rsa::SignError::Entropy(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable
            )))
        );
        verifier
            .verify(
                b"m",
                crate::signature::Signature(&signer.sign(b"m").unwrap()),
            )
            .unwrap();
    }

    fn small() -> RsaPrivateKey {
        let pem = include_str!("../testdata/rsa512_selfsigned_key.pem");
        crate::keys::PrivateKeyReadOptions::new()
            .rsa_sizes(ModulusSizes::SUPPORTED)
            .pem_format(crate::keys::PrivateFormat::Pkcs8)
            .read_pem_as::<RsaPrivateKey>(pem)
            .unwrap()
    }

    #[test]
    fn a_key_that_is_unfit_makes_no_signer() {
        let good = rsa_test_key_a();
        let expected = Error::ModulusBits {
            bits: 512,
            allowed: SIZES,
        };
        assert_eq!(Ps256Signer::new(small()).err(), Some(expected));
        // Anybody can sign for e = 1.
        let open = crate::rsa::fixtures::with_exponent_one(&good);
        assert_eq!(Ps256Signer::new(open).err(), Some(Error::Exponent));
        // That a factor is not prime is found out by signing.
        let composite = Ps256Signer::new(rsa_key_with_a_composite_factor()).unwrap();
        assert_eq!(
            composite.sign_with_rng(b"m", &mut rng()),
            Err(crate::rsa::SignError::SelfCheck)
        );
        assert_eq!(
            Ps256Signer::new(good.clone())
                .unwrap()
                .public_key()
                .modulus(),
            good.modulus()
        );
    }

    /// Either format is found wherever it is, and nobody chooses between two keys.
    #[test]
    fn the_only_key_of_a_text_signs() {
        use crate::der::PemError;
        let key = rsa_test_key_a();
        let (pkcs1, pkcs8) = (key.to_pkcs1_pem(), key.to_pkcs8_pem());
        for pem in [&*pkcs1, &*pkcs8] {
            let commented = ["# the key of the tokens\n", pem].concat();
            let signer = Ps256Signer::from_pem(&commented).unwrap();
            assert_eq!(
                signer.public_key().to_pkcs1_der(),
                key.public_key().to_pkcs1_der()
            );
        }
        let refused = |pem: &str| Ps256Signer::from_pem(pem).err();
        let because = |cause: PemError| Some(PrivateKeyError::Der(cause.into()));
        for both in [[&*pkcs1, &*pkcs8].concat(), [&*pkcs8, &*pkcs1].concat()] {
            assert_eq!(refused(&both), because(PemError::Several));
        }

        let wrong_label = pkcs8.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        assert_eq!(
            refused(&wrong_label),
            Some(PrivateKeyError::PemLabelMismatch)
        );
        let ec = p384_key(b"ps256").to_sec1_pem();
        assert_eq!(refused(&ec), Some(PrivateKeyError::WrongKind));
        assert!(refused(&small().to_pkcs1_pem()).is_some());
    }

    #[test]
    fn a_key_that_is_unfit_makes_no_verifier() {
        let key = rsa_test_key_a().public_key().clone();
        let refused = |key| Ps256Verifier::new(key).err();
        let size = Error::ModulusBits {
            bits: 512,
            allowed: SIZES,
        };
        assert_eq!(
            refused(AnyPublicKey::Rsa(small().public_key().clone())),
            Some(VerifierError::Rsa(size))
        );
        let ec = p384_key(b"ps256").public_key();
        let unsupported = Some(VerifierError::RsaRequired);
        assert_eq!(refused(AnyPublicKey::Ecdsa(ec)), unsupported);

        let unsupported = Some(VerifierError::PssRestriction);
        let restricted = |salt_len, hash, mgf1_hash| {
            let params = PssParams::new(
                crate::rsa::PssDigests {
                    message: hash,
                    mask: mgf1_hash,
                },
                salt_len,
            )
            .minimum();
            refused(AnyPublicKey::RsaPss(
                key.clone(),
                PssRestriction::Restricted(params),
            ))
        };
        let (sha256, sha384) = (HashId::Sha256, HashId::Sha384);
        // The restriction names the shortest salt.
        assert_eq!(restricted(20, sha256, sha256), None);
        assert_eq!(restricted(32, sha256, sha256), None);
        assert_eq!(restricted(33, sha256, sha256), unsupported);
        assert_eq!(restricted(32, sha256, sha384), unsupported);
        assert_eq!(restricted(32, sha384, sha256), unsupported);
        let any = AnyPublicKey::RsaPss(key, PssRestriction::Unrestricted);
        assert_eq!(refused(any), None);
        // What the key is for comes before how large it is.
        let other_use = PssRestriction::for_hash(sha384);
        let both = AnyPublicKey::RsaPss(small().public_key().clone(), other_use);
        assert_eq!(refused(both), unsupported);
    }

    #[test]
    fn only_ps256_verifies() {
        let key = rsa_test_key_a();
        let verifier = Ps256Verifier::new(AnyPublicKey::Rsa(key.public_key().clone())).unwrap();
        let good = Ps256Signer::new(key.clone())
            .unwrap()
            .sign_with_rng(b"m", &mut rng())
            .unwrap();
        assert_eq!(
            verifier.verify(b"m", crate::signature::Signature(&good)),
            Ok(())
        );
        assert_eq!(
            verifier.verify(b"n", crate::signature::Signature(&good)),
            Err(crate::rsa::VerifyError::Verification)
        );
        assert_eq!(
            verifier.verify(b"m", crate::signature::Signature(&good[1..])),
            Err(crate::rsa::VerifyError::InvalidLength)
        );
        let short = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20));
        let mask = PssSpec::<Mgf1Scheme<Sha256, Sha384>>::new(PssSalt::Digest);
        for other in [
            short.sign(&key, b"m", &mut rng()).unwrap(),
            mask.sign(&key, b"m", &mut rng()).unwrap(),
            key.sign_pkcs1v15_with_rng::<Sha256, _>(b"m", &mut rng())
                .unwrap(),
            Ps256Signer::new(rsa_test_key_b())
                .unwrap()
                .sign_with_rng(b"m", &mut rng())
                .unwrap(),
        ] {
            assert_eq!(
                verifier.verify(b"m", crate::signature::Signature(&other)),
                Err(crate::rsa::VerifyError::Verification)
            );
        }
    }

    #[test]
    fn debug_shows_no_key() {
        let signer = Ps256Signer::new(rsa_test_key_a()).unwrap();
        let shown = alloc::format!("{signer:?}");
        assert!(shown.starts_with("Ps256Signer(RsaPrivateKey {"), "{shown}");
        for limb in signer.0.private_exponent().arithmetic().as_limbs() {
            assert!(!shown.contains(&alloc::format!("{limb}")), "{shown}");
        }
    }
}
