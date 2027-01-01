//! Where the fields of a `TBSCertificate` lie. This is the only reader of their order.
use super::Version;
use crate::x509::extension::Extensions;
use crate::x509::fault::ExtensionsField;
use crate::x509::{EncodedName, Error, Fault, NameRef, SerialNumber, Validity};
use straumr_crypto::der::{AlgorithmIdentifier, Reader, is_canonical_bit_string, tag};

/// The fields of a `TBSCertificate` (RFC 5280 §4.1), found in one pass. Apart from the version
/// and the algorithm they are what the encoding has there, and nobody has looked into them:
/// whoever needs one asks for it, so a certificate can be inspected as far as it is sound.
pub(super) type Tbs<'a> = Located<'a, Version, AlgorithmIdentifier<'a>>;

/// The platform needs locations even if a serial or algorithm cannot be
/// decoded. Local parsing checks those as it goes to preserve error order.
pub(crate) struct Located<'a, V, A> {
    pub(super) version: V,
    pub(crate) serial: &'a [u8],
    pub(crate) algorithm: A,
    pub(crate) issuer: NameRef<'a>,
    pub(super) validity: &'a [u8],
    pub(crate) subject: NameRef<'a>,
    pub(crate) spki: &'a [u8],
    pub(super) fields: &'a [u8],
    issuer_at: usize,
    pub(crate) rest: Reader<'a>,
}

impl<'a, V, A> Located<'a, V, A> {
    pub(crate) fn locate<E: From<straumr_crypto::der::Error>>(
        mut seq: Reader<'a>,
        version: impl FnOnce(&mut Reader<'a>) -> Result<V, E>,
        serial: impl FnOnce(&mut Reader<'a>) -> Result<&'a [u8], E>,
        algorithm: impl FnOnce(&mut Reader<'a>) -> Result<A, E>,
    ) -> Result<Self, E> {
        Ok(Self {
            fields: seq.remaining(),
            version: version(&mut seq)?,
            serial: serial(&mut seq)?,
            algorithm: algorithm(&mut seq)?,
            issuer_at: seq.position(),
            issuer: EncodedName(seq.read_element()?.encoded()),
            validity: seq.read_element()?.encoded(),
            subject: EncodedName(seq.read_element()?.encoded()),
            spki: seq.read_element()?.encoded(),
            rest: seq,
        })
    }
}

impl Version {
    fn read(seq: &mut Reader<'_>) -> Result<Self, Error> {
        // `version [0] EXPLICIT Version DEFAULT v1`, so v1 (0) is never written.
        Ok(if seq.peek_tag() == Some(tag::context::<0>()) {
            let mut version = Reader::new(seq.read_tlv(tag::context::<0>())?);
            let number = version.read_integer_body()?;
            version.finish()?;
            match number {
                [1] => Self::V2,
                [2] => Self::V3,
                _ => return Err(Error::Malformed(Fault::CertificateVersion)),
            }
        } else {
            Self::V1
        })
    }
}

/// Relative to the first byte of the encoded TBSCertificate.
#[derive(Clone, Copy)]
pub(super) struct Locations {
    pub(super) issuer: usize,
    pub(super) validity: usize,
    pub(super) subject: usize,
    pub(super) spki_end: usize,
    pub(super) fields_len: usize,
}
impl<'a> Tbs<'a> {
    pub(super) fn read(der: &'a [u8]) -> Result<Self, Error> {
        Self::locate(
            Reader::only_sequence(der)?,
            Version::read,
            |seq| Ok(seq.read_integer_body()?),
            |seq| Ok(AlgorithmIdentifier::read(seq)?),
        )
    }

    pub(super) fn locations(&self) -> Locations {
        Locations {
            issuer: self.issuer_at,
            validity: self.issuer_at + self.issuer.as_bytes().len(),
            subject: self.issuer_at + self.issuer.as_bytes().len() + self.validity.len(),
            spki_end: self.rest.position(),
            fields_len: self.fields.len(),
        }
    }

    /// A serial number is not negative and has a magnitude of at most 20 octets.
    pub(super) fn serial(&self) -> Result<SerialNumber, Error> {
        let integer = straumr_crypto::der::unsigned_integer(self.serial)?;
        if integer.magnitude().len() > crate::x509::limits::MAGNITUDE_OCTETS {
            return Err(Error::Malformed(Fault::SerialTooLong));
        }
        Ok(SerialNumber::from_der_integer(integer))
    }

    pub(super) fn validity(&self) -> Result<Validity, Error> {
        Validity::decode_for_issuer(&mut Reader::new(self.validity), self.issuer.is_empty())
    }

    /// The bytes before the extensions, and the extensions.
    pub(super) fn split_at_extensions(
        version: Version,
        fields: &'a [u8],
        mut rest: Reader<'a>,
    ) -> Result<(&'a [u8], Extensions<'a>), Error> {
        // issuerUniqueID [1] and subjectUniqueID [2] are IMPLICIT BIT STRINGs, each at
        // most once and in that order, and RFC 5280 §4.1.2.8 has none in v1.
        for (tag, too_old, no_bits) in [
            (
                tag::context_primitive::<1>(),
                Fault::IssuerUniqueIdVersion,
                Fault::IssuerUniqueIdBits,
            ),
            (
                tag::context_primitive::<2>(),
                Fault::SubjectUniqueIdVersion,
                Fault::SubjectUniqueIdBits,
            ),
        ] {
            if rest.peek_tag() == Some(tag) {
                let raw = rest.read_tlv(tag)?;
                if !version.unique_ids() {
                    return Err(Error::Malformed(too_old));
                }
                if !is_canonical_bit_string(raw) {
                    return Err(Error::Malformed(no_bits));
                }
            }
        }
        let before = &fields[..fields.len() - rest.remaining().len()];
        let extensions = Extensions::read_last_field::<3>(ExtensionsField::Certificate, rest)?;
        // RFC 5280 §4.1.2.1: extensions MUST only appear in v3 certificates.
        // Reject any v1 / v2 certificate that carries an `[3] extensions`
        // block - historically a downgrade vector when a verifier was
        // lulled into reading critical extensions (basicConstraints,
        // keyUsage, ...) from a cert it then treated as pre-v3 and so
        // exempted from extension-driven policy.
        if !version.extensions() && !extensions.is_empty() {
            return Err(Error::Malformed(Fault::ExtensionsVersion));
        }
        Ok((before, extensions))
    }
}
