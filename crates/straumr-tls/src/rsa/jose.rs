//! JSON Web Signature support.
use super::{BoxedRsaPrivateKey, Error};
use crate::rng::{CryptoRng, OsRng, RngCore};
use crate::rsa::{Mgf1Scheme, PssSalt, PssSpec};
use alloc::vec::Vec;

/// JOSE PS256 signing with SHA-256, MGF1-SHA256 and a fresh 32-byte salt.
pub struct Ps256Signer(BoxedRsaPrivateKey);

impl Ps256Signer {
    const POLICY: super::RsaPolicy = super::RsaPolicy {
        min_bits: crate::signature_registry::DEFAULT_MIN_RSA_BITS as usize,
        ..super::RsaPolicy::DEFAULT
    };

    /// Load an unencrypted PKCS#8 or PKCS#1 PEM key.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let key = if pem
            .trim_start()
            .starts_with("-----BEGIN RSA PRIVATE KEY-----")
        {
            BoxedRsaPrivateKey::from_pkcs1_pem_with_policy(pem, &Self::POLICY)?
        } else {
            BoxedRsaPrivateKey::from_pkcs8_pem_with_policy(pem, &Self::POLICY)?
        };
        Ok(Self(key))
    }
    /// Load unencrypted PKCS#8 DER.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        BoxedRsaPrivateKey::from_pkcs8_der_with_policy(der, &Self::POLICY).map(Self)
    }
    /// Sign the original message bytes, e.g. the ASCII JWT signing input.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with_rng(message, &mut OsRng)
    }

    /// Signs with a caller-supplied cryptographic source for the PSS salt.
    pub fn sign_with_rng(
        &self,
        message: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, Error> {
        PssSpec::<Mgf1Scheme<crate::hash::Sha256>>::new(PssSalt::Digest).sign(&self.0, message, rng)
    }
}
