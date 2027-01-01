//! A document that lacks nothing but its signature.
use super::cert::certifies;
use super::signed::signed_fields;
use super::signer::{CertSigner, check_issuance};
use super::{Error, Fault, SignatureAlgorithm};
use alloc::{boxed::Box, vec::Vec};
use straumr_crypto::{keys::AnyPublicKey, rng::CryptoRng, signature::Signature};

type Assemble<D, E> = Box<dyn FnOnce(Vec<u8>) -> Result<D, E> + Send + Sync>;

/// Immutable input to a local or external signer. The key and algorithm
/// used for verification are fixed before the bytes become available.
pub struct Prepared<D, E = Error> {
    tbs: Vec<u8>,
    algorithm: SignatureAlgorithm,
    key: AnyPublicKey,
    assemble: Assemble<D, E>,
}

impl<D, E: From<Error>> Prepared<D, E> {
    pub(crate) fn new(
        tbs: Vec<u8>,
        algorithm: SignatureAlgorithm,
        key: &AnyPublicKey,
        assemble: impl FnOnce(Vec<u8>) -> Result<D, E> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        check_issuance(algorithm)?;
        algorithm.with_key(key).map_err(|_| Error::KeyMismatch)?;
        Ok(Self {
            tbs,
            algorithm,
            key: key.clone(),
            assemble: Box::new(assemble),
        })
    }

    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Verify before assembling the document, including for external signers.
    pub fn finish(self, signature: &[u8]) -> Result<D, E> {
        if signature.is_empty() {
            return Err(Error::Malformed(Fault::EmptySignature).into());
        }
        self.algorithm
            .with_key(&self.key)
            .map_err(|_| Error::KeyMismatch)?
            .verify(&self.tbs, Signature(signature))
            .map_err(Error::from)?;
        (self.assemble)(signed_fields(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            signature,
        ))
    }

    pub fn sign_with_rng(self, signer: &CertSigner<'_>, rng: &mut impl CryptoRng) -> Result<D, E> {
        if !certifies(&self.key, &signer.public_key()) {
            return Err(Error::KeyMismatch.into());
        }
        let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
        self.finish(&signature)
    }
}
