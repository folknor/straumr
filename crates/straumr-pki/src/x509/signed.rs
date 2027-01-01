//! What certificates, requests, CRLs and OCSP responses have around them: `SEQUENCE { data,
//! algorithm, signature }` (the `SIGNED` of RFC 5280 §4.1.1, §5.1.1, RFC 2986 §4.2 and RFC
//! 6960 §4.2.1). It is read here and nowhere else.

use super::{Error, Fault, KeptAlgorithm, SignatureAlgorithmIdentifier};
use crate::signature_registry::{self, SignaturePolicy, SignatureRefusal};
use alloc::{sync::Arc, vec::Vec};
use core::ops::Range;
use straumr_crypto::der::{AlgorithmIdentifier, Oid, OidBuf, Reader};
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::signature::Signature;

/// The three common DER fields before the enclosing SEQUENCE.
/// OCSP may append certificates after the signature.
pub(crate) fn signed_fields(
    mut tbs: alloc::vec::Vec<u8>,
    algorithm: &[u8],
    signature: &[u8],
) -> alloc::vec::Vec<u8> {
    tbs.extend_from_slice(algorithm);
    tbs.extend_from_slice(&straumr_crypto::der::encode_bit_string(signature));
    tbs
}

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
    // The enclosing sequence ends at the end of the input, including
    // BasicOCSPResponse which is the last OCTET STRING in the response.
    after_tbs: usize,
    after_signature: usize,
}

impl<'a> Envelope<'a> {
    /// Reads the three fields that come next. What may follow them is for the caller, since
    /// an OCSP response has certificates there.
    pub(crate) fn read(fields: &mut Reader<'a>) -> Result<Self, Error> {
        let tbs = fields.read_element()?.encoded();
        Reader::only_sequence(tbs)?;
        let after_tbs = fields.remaining().len();
        let algorithm = AlgorithmIdentifier::read(fields)?;
        // A whole number of octets, as every algorithm here has it.
        let signature = fields.read_bit_string()?;
        Ok(Self {
            tbs,
            algorithm,
            signature,
            after_tbs,
            after_signature: fields.remaining().len(),
        })
    }

    pub(super) fn tbs_range(self, end: usize) -> Range<usize> {
        let end = end - self.after_tbs;
        end - self.tbs.len()..end
    }
    fn signature_range(self, end: usize) -> Range<usize> {
        let end = end - self.after_signature;
        end - self.signature.len()..end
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

    /// RFC 5280 requires equality including the parameters in both signed structures.
    pub(crate) fn agrees(inner: AlgorithmIdentifier<'_>, outer: AlgorithmIdentifier<'_>) -> bool {
        inner == outer
    }

    /// Refuses one without a signature.
    pub(crate) fn signed(self) -> Result<Signed<'a>, Error> {
        if self.signature.is_empty() {
            return Err(Error::Malformed(Fault::EmptySignature));
        }
        Ok(Signed(self))
    }
}

/// An [`Envelope`] with a signature in it, which nobody has verified yet.
#[derive(Clone, Copy)]
pub(crate) struct Signed<'a>(Envelope<'a>);

impl<'a> Signed<'a> {
    pub(super) fn envelope(self) -> Envelope<'a> {
        self.0
    }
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
}

/// A [`Signed`] for whoever keeps the DER it was read out of: where the parts lie in that,
/// and the algorithm, read once.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct KeptSignature {
    der: Arc<Vec<u8>>,
    tbs: Range<usize>,
    signature: Range<usize>,
    algorithm: KeptAlgorithm,
}
impl KeptSignature {
    pub(crate) fn of(whole: &Arc<Vec<u8>>, signed: Signed<'_>) -> Result<Self, Error> {
        Ok(Self {
            der: Arc::clone(whole),
            tbs: signed.0.tbs_range(whole.len()),
            signature: signed.0.signature_range(whole.len()),
            algorithm: signed.algorithm()?.keep(),
        })
    }
    pub(crate) fn algorithm_oid(&self) -> Oid<'_> {
        self.algorithm().oid()
    }
    pub(crate) fn algorithm(&self) -> SignatureAlgorithmIdentifier<'_> {
        self.algorithm.get()
    }
    pub(crate) fn evidence(&self) -> Evidence<'_> {
        self.input().evidence()
    }
    pub(crate) fn input(&self) -> SignatureInput<'_> {
        SignatureInput {
            algorithm: self.algorithm(),
            tbs: &self.der[self.tbs.clone()],
            signature: Signature(&self.der[self.signature.clone()]),
        }
    }
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }
    pub(crate) fn into_der(self) -> Vec<u8> {
        Arc::unwrap_or_clone(self.der)
    }
}

/// Inspection also admits an empty signature. Only a signed envelope
/// can yield evidence for verification.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct KeptEnvelope {
    der: Arc<Vec<u8>>,
    tbs: Range<usize>,
    signature: Range<usize>,
    algorithm: Result<KeptAlgorithm, (OidBuf, Error)>,
}

impl KeptEnvelope {
    pub(super) fn of(whole: &Arc<Vec<u8>>, envelope: Envelope<'_>) -> Self {
        Self {
            der: Arc::clone(whole),
            tbs: envelope.tbs_range(whole.len()),
            signature: envelope.signature_range(whole.len()),
            algorithm: SignatureAlgorithmIdentifier::read(&envelope.algorithm)
                .map(SignatureAlgorithmIdentifier::keep)
                .map_err(|error| (envelope.algorithm.oid().into(), error)),
        }
    }

    pub(crate) fn algorithm_oid(&self) -> Oid<'_> {
        match &self.algorithm {
            Ok(algorithm) => algorithm.get().oid(),
            Err((oid, _)) => oid.as_oid(),
        }
    }

    pub(crate) fn algorithm(&self) -> Result<SignatureAlgorithmIdentifier<'_>, Error> {
        self.algorithm
            .as_ref()
            .map(KeptAlgorithm::get)
            .map_err(|(_, error)| error.clone())
    }

    pub(super) fn signed(&self) -> Result<Evidence<'_>, Error> {
        if self.signature.is_empty() {
            return Err(Error::Malformed(Fault::EmptySignature));
        }
        Ok(self.evidence())
    }

    pub(super) fn der(&self) -> &[u8] {
        &self.der
    }
    pub(super) fn evidence(&self) -> Evidence<'_> {
        let whole = &self.der;
        Evidence {
            algorithm: self.algorithm(),
            tbs: &whole[self.tbs.clone()],
            signature: Signature(&whole[self.signature.clone()]),
        }
    }
}

/// A signature with what it is over. Certificates, requests, CRLs and OCSP responses are all
/// verified here.
#[derive(Clone)]
pub(crate) struct Evidence<'a> {
    algorithm: Result<SignatureAlgorithmIdentifier<'a>, Error>,
    tbs: &'a [u8],
    signature: Signature<'a>,
}

/// Evidence paired with the exact key that passed policy admission.
/// The caller can consult a cache or charge its budget before execution.
pub(crate) struct Admitted<'a> {
    pair: straumr_crypto::signature::Fitting<&'a AnyPublicKey>,
    input: SignatureInput<'a>,
}

/// Complete signed input with a decoded algorithm, projected from one envelope.
#[derive(Clone, Copy)]
pub(crate) struct SignatureInput<'a> {
    algorithm: SignatureAlgorithmIdentifier<'a>,
    tbs: &'a [u8],
    signature: Signature<'a>,
}
impl<'a> Signed<'a> {
    pub(crate) fn input(self) -> Result<SignatureInput<'a>, Error> {
        Ok(SignatureInput {
            algorithm: self.algorithm()?,
            tbs: self.tbs(),
            signature: Signature(self.signature()),
        })
    }
}
impl<'a> SignatureInput<'a> {
    pub(super) fn stored(
        algorithm: SignatureAlgorithmIdentifier<'a>,
        tbs: &'a [u8],
        signature: Signature<'a>,
    ) -> Self {
        Self {
            algorithm,
            tbs,
            signature,
        }
    }
    pub(super) fn signature(self) -> &'a [u8] {
        self.signature.0
    }
    pub(super) fn evidence(self) -> Evidence<'a> {
        Evidence {
            algorithm: Ok(self.algorithm),
            tbs: self.tbs,
            signature: self.signature,
        }
    }
    pub(crate) fn algorithm(self) -> SignatureAlgorithmIdentifier<'a> {
        self.algorithm
    }
    #[cfg(test)]
    pub(crate) fn tbs(self) -> &'a [u8] {
        self.tbs
    }
    pub(crate) fn admit(
        self,
        key: &'a AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<Admitted<'a>, SignatureRefusal> {
        let pair = policy.check_chain_signature(key, &self.algorithm)?;
        Ok(Admitted { pair, input: self })
    }
    pub(crate) fn verify(self, key: &AnyPublicKey) -> Result<(), Error> {
        signature_registry::verify(key, &self.algorithm, self.tbs, self.signature)
    }
}
impl Admitted<'_> {
    pub(crate) fn verify(self) -> Result<(), Error> {
        self.pair
            .verify(self.input.tbs, self.input.signature)
            .map_err(Error::from)
    }
}

pub(crate) enum AdmissionFailure {
    Algorithm(Error),
    Policy(SignatureRefusal),
}

impl From<AdmissionFailure> for Unverified {
    fn from(refusal: AdmissionFailure) -> Self {
        match refusal {
            AdmissionFailure::Algorithm(error) => Self::Unchecked(error),
            AdmissionFailure::Policy(reason) => match reason {
                SignatureRefusal::Mismatch => Self::Failed(Error::KeyMismatch),
                SignatureRefusal::UnsupportedAlgorithm => {
                    Self::Unchecked(Error::UnsupportedAlgorithm)
                }
                SignatureRefusal::DisallowedAlgorithm => Self::DisallowedAlgorithm,
                SignatureRefusal::DisallowedKey => Self::DisallowedKey,
            },
        }
    }
}

impl<'a> Evidence<'a> {
    fn input(self) -> Result<SignatureInput<'a>, Error> {
        Ok(SignatureInput {
            algorithm: self.algorithm?,
            tbs: self.tbs,
            signature: self.signature,
        })
    }
    pub(crate) fn admit(
        self,
        key: &'a AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<Admitted<'a>, AdmissionFailure> {
        self.input()
            .map_err(AdmissionFailure::Algorithm)?
            .admit(key, policy)
            .map_err(AdmissionFailure::Policy)
    }
    /// Verifies the signature by the given key without a strength requirement.
    pub(crate) fn verify(self, key: &AnyPublicKey) -> Result<(), Error> {
        self.input()?.verify(key)
    }

    /// The same if `policy` permits such a signature by such a key.
    pub(crate) fn verify_with_policy(
        self,
        key: &AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<(), Unverified> {
        self.admit(key, policy)?
            .verify()
            .map_err(Unverified::Failed)
    }
}

/// Why a signature does not count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unverified {
    /// The policy refuses this algorithm before verification.
    DisallowedAlgorithm,
    /// The policy refuses the signing key before verification.
    DisallowedKey,
    /// The document or its algorithm could not be read or supported.
    Unchecked(Error),
    /// It is not a signature of this by the key.
    Failed(Error),
}

impl core::fmt::Display for Unverified {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::DisallowedAlgorithm => "signature algorithm not permitted by policy",
            Self::DisallowedKey => "signature key not permitted by policy",
            Self::Unchecked(_) => "signature was not checked",
            Self::Failed(_) => "signature verification failed",
        })
    }
}

impl core::error::Error for Unverified
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::DisallowedAlgorithm => Some(&Error::DisallowedAlgorithm),
            Self::DisallowedKey => Some(&Error::DisallowedKey),
            Self::Unchecked(error) | Self::Failed(error) => Some(error),
        }
    }
}
impl straumr_base::QuotesNobody for Unverified {}
