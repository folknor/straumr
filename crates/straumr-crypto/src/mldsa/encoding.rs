//! RFC 9881 containers.
#![forbid(clippy::cast_possible_truncation)]

use super::*;
use crate::der::{self, AlgorithmIdentifier, Oid, Reader, tag};
use crate::keys::SubjectPublicKeyInfo;
use crate::keys::{self, pkcs8::PrivateKeyInfo};

impl ParameterSet {
    /// The set that this identifier names, if it is one of them.
    pub fn from_oid(oid: Oid<'_>) -> Option<Self> {
        Self::ALL.iter().copied().find(|set| set.oid() == oid)
    }

    pub(super) fn algorithm(self) -> Vec<u8> {
        der::algorithm_identifier(self.oid(), crate::der::Parameters::Absent)
    }

    // Parameters are a fault only where the algorithm is one of ours: others have some.
    fn from_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
        let set = Self::from_oid(algorithm.oid()).ok_or(Error::UnexpectedAlgorithm)?;
        algorithm.no_parameters()?;
        Ok(set)
    }
}

impl PublicKey {
    /// Encodes an RFC 9881 SubjectPublicKeyInfo with absent parameters.
    pub fn to_spki_der(&self) -> Vec<u8> {
        der::encode_sequence(
            &[
                self.set.algorithm(),
                der::encode_bit_string(self.as_bytes()),
            ]
            .concat(),
        )
    }
    /// Decodes a complete RFC 9881 SubjectPublicKeyInfo. A key of another algorithm is
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_spki_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_spki(&SubjectPublicKeyInfo::from_der(bytes)?)
    }

    pub(crate) fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, Error> {
        let set = ParameterSet::from_algorithm(&spki.algorithm())?;
        Self::from_bytes(set, spki.key())
    }
}

crate::keys::pkcs8::pkcs8_writers!(PrivateKey);

impl PrivateKey {
    /// RFC 9881 seed form when possible, expanded form otherwise.
    pub fn to_pkcs8_der(&self) -> crate::SecretBytes {
        let inner = match self.seed() {
            Some(seed) => crate::der::SecretWriter::tlv(tag::context_primitive::<0>(), seed),
            None => crate::der::SecretWriter::tlv(tag::OCTET_STRING, self.expanded_bytes()),
        };
        keys::pkcs8::encode(&self.parameter_set().algorithm(), &inner)
    }

    /// Imports the seed, the expanded key or both from the PKCS#8 structure of
    /// RFC 9881 (see [`keys::pkcs8`]). The algorithm has no parameters, and any
    /// other than ML-DSA is [`Error::UnexpectedAlgorithm`]. A public key beside
    /// the private one has to be its own. See [Self::from_expanded_bytes].
    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs8_info(&PrivateKeyInfo::parse(bytes)?)
    }

    /// Imports a PKCS#8 PEM document (`-----BEGIN PRIVATE KEY-----`), as
    /// [`from_pkcs8_der`](Self::from_pkcs8_der).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        Self::from_pkcs8_der(&der::pem_decode_secret(pem, der::PemLabel::PrivateKey)?)
    }

    pub(crate) fn from_pkcs8_info(info: &PrivateKeyInfo<'_>) -> Result<Self, Error> {
        let set = ParameterSet::from_algorithm(&info.algorithm())?;
        let seed = |bytes: &[u8]| -> Result<Self, Error> {
            let seed = bytes.try_into().map_err(|_| Error::InvalidKey {
                set,
                form: KeyForm::Seed,
                fault: ImportFault::Length,
            })?;
            Ok(Self::from_seed(set, seed))
        };
        let mut inner = Reader::new(info.private_key());
        let (kind, value) = inner.read_element()?.parts();
        inner.finish()?;
        let key = match kind {
            t if t == tag::context_primitive::<0>() => seed(value)?,
            tag::OCTET_STRING => Self::from_expanded_bytes(set, value)?,
            tag::SEQUENCE => {
                let mut pair = Reader::new(value);
                let short = pair.read_octet_string()?;
                let expanded = pair.read_octet_string()?;
                pair.finish()?;
                let key = seed(short)?;
                key.check_expanded(expanded)?;
                key
            }
            _ => return Err(der::Error::Malformed.into()),
        };
        if info
            .public_key()
            .is_some_and(|public| public != key.public_key().as_bytes())
        {
            return Err(Error::InvalidKey {
                set,
                form: KeyForm::PrivateEnvelope,
                fault: ImportFault::Inconsistent,
            });
        }
        Ok(key)
    }
}
