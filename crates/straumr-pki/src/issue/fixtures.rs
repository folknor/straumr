//! Documents that no issuer here would grant, for the tests of whoever reads and judges them.
//!
//! A peer can send anything that a key signs: a certificate whose issuer it does not name, one
//! without the extensions that it needs, a list that was never current. What a document has to be
//! to be read at all is not given up: everything that goes through [`Unsigned`] is read back by the
//! reader of the document, as what the issuers of this crate make is. One step alone is left out
//! that they have, the check of the signature, so a signature can be wrong too.
//!
//! What cannot be read back is put together from bytes: [`build_tbs_raw`], [`signed`] and
//! [`ocsp_der`].
use crate::x509::signed::signed_fields;
use crate::x509::{CertSigner, Error, SignatureAlgorithm};
use alloc::{boxed::Box, vec::Vec};
use straumr_crypto::{der::encode_sequence, rng::CryptoRng};

mod certificate;
mod crl;
mod ocsp;

pub use certificate::{build_tbs_raw, legacy_extensions};
pub use crl::CrlFixture;
pub use ocsp::{ResponseData, ocsp_der, read_back};

type ReadBack<D, E> = Box<dyn FnOnce(Vec<u8>) -> Result<D, E> + Send + Sync>;

/// A document without its signature. Whether the one that it gets is right is not asked.
pub struct Unsigned<D, E = Error> {
    pub(crate) tbs: Vec<u8>,
    pub(crate) algorithm: SignatureAlgorithm,
    /// From the three signed fields.
    read_back: ReadBack<D, E>,
}

impl<D, E: From<Error>> Unsigned<D, E> {
    fn new(
        input: crate::x509::Tbs<D>,
        read_back: impl FnOnce(Vec<u8>) -> Result<D, E> + Send + Sync + 'static,
    ) -> Self {
        let (tbs, algorithm) = input.parts();
        Self {
            tbs,
            algorithm,
            read_back: Box::new(read_back),
        }
    }

    /// What is to be signed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// The signer has to have the algorithm that the document names.
    pub fn sign_with_rng(self, signer: &CertSigner<'_>, rng: &mut impl CryptoRng) -> Result<D, E> {
        let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
        self.finish(&signature)
    }

    pub fn finish(self, signature: &[u8]) -> Result<D, E> {
        (self.read_back)(signed_fields(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            signature,
        ))
    }
}

/// `SEQUENCE { tbs, algorithm, signature }`, whatever they are. An OCSP response has more around it:
/// [`ocsp_der`].
pub fn signed(tbs: Vec<u8>, algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
    encode_sequence(&signed_fields(tbs, algorithm, signature))
}
