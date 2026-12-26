//! What certificates, requests, CRLs and OCSP responses have around them: `SEQUENCE { data,
//! algorithm, signature }` (the `SIGNED` of RFC 5280 §4.1.1, §5.1.1, RFC 2986 §4.2 and RFC
//! 6960 §4.2.1). It is read here and nowhere else.

use super::{Error, SignatureAlgorithmIdentifier};
use straumr_crypto::der::{AlgorithmIdentifier, Reader};
use straumr_crypto::keys::AnyPublicKey;

/// The three fields, each framed as what it is.
///
/// This is enough to look at what was signed. Whoever goes on to judge it asks for
/// [`signed`](Self::signed): a certificate without a signature exists on purpose (RFC 9925),
/// and nothing may ever take it for one with a signature.
#[derive(Clone, Copy)]
pub(crate) struct Envelope<'a> {
    /// The SEQUENCE that the signature is over, with tag and length.
    pub tbs: &'a [u8],
    pub algorithm: AlgorithmIdentifier<'a>,
    pub signature: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Reads the three fields that come next. What may follow them is for the caller, since
    /// an OCSP response has certificates there.
    pub(crate) fn read(fields: &mut Reader<'a>) -> Result<Self, Error> {
        let tbs = fields.read_element()?;
        Reader::only_sequence(tbs)?;
        let algorithm = AlgorithmIdentifier::read(fields)?;
        // A whole number of octets, as every algorithm here has it.
        let signature = fields.read_bit_string()?;
        Ok(Self {
            tbs,
            algorithm,
            signature,
        })
    }

    /// Reads a structure that has nothing else and is all there is in `der`.
    ///
    /// Two readers have to agree on what was signed, so nothing may follow, inside the
    /// SEQUENCE or after it (X.690 §11).
    pub(crate) fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut fields = Reader::only_sequence(der)?;
        let envelope = Self::read(&mut fields)?;
        fields.finish()?;
        Ok(envelope)
    }

    /// Refuses one without a signature.
    pub(crate) fn signed(self) -> Result<Signed<'a>, Error> {
        if self.signature.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Signed(self))
    }
}

/// An [`Envelope`] with a signature in it, which nobody has verified yet.
#[derive(Clone, Copy)]
pub(crate) struct Signed<'a>(Envelope<'a>);

impl<'a> Signed<'a> {
    /// The SEQUENCE that the signature is over, with tag and length.
    pub(crate) fn tbs(self) -> &'a [u8] {
        self.0.tbs
    }

    /// The algorithm as it is encoded.
    pub(crate) fn raw_algorithm(self) -> AlgorithmIdentifier<'a> {
        self.0.algorithm
    }

    /// The algorithm with the parameters that a verifier needs.
    pub(crate) fn algorithm(self) -> Result<SignatureAlgorithmIdentifier<'a>, Error> {
        SignatureAlgorithmIdentifier::read(&self.0.algorithm)
    }

    pub(crate) fn signature(self) -> &'a [u8] {
        self.0.signature
    }

    /// Verifies the signature by `key`. No strength is asked for: whoever has a policy
    /// checks that before.
    pub(crate) fn verify(self, key: &AnyPublicKey) -> Result<(), Error> {
        crate::signature_registry::verify(key, &self.algorithm()?, self.0.tbs, self.0.signature)
    }
}
