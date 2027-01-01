//! The `TBSCertificate` as it is written, and a look at it before anybody signs it.
use super::Version;
use super::admission::{AdmissionError, check_usage};
use super::frame::{Frame, read_subject_key};
use crate::x509::extension::{
    self, Criticality, ExtendedKeyUsage, Extension, Kind, NameConstraints, SubjectAltNames,
};
use crate::x509::fault::{ExtensionsField, ExtensionsRule};
use crate::x509::serial::IssuableSerial;
use crate::x509::{Error, Name, NameRef, SignatureAlgorithmIdentifier, Validity};
use alloc::vec::Vec;
use straumr_crypto::der::{AlgorithmIdentifier, encode_context, encode_integer, encode_sequence};
use straumr_crypto::keys::AnyPublicKey;

/// The dates, checked to be of a kind that a certificate can have.
pub(crate) struct SigningWindow(Vec<u8>);
impl SigningWindow {
    pub(crate) fn new(validity: &Validity) -> Result<Self, Error> {
        Ok(Self(validity.to_der()?))
    }
}

/// What an issuer says of its subject, each of a kind that can be signed.
pub(crate) struct Issuance<'a> {
    pub(crate) issuer: &'a Name,
    pub(crate) subject: &'a Name,
    pub(crate) key: &'a AnyPublicKey,
    pub(crate) validity: SigningWindow,
    pub(crate) serial: IssuableSerial,
    pub(crate) extensions: &'a [Extension],
}

/// Raw fields for the encoder. Only fixtures may supply their own SPKI
/// and algorithm bytes, including deliberately malformed ones. Production
/// issuance checks the complete document before releasing the signed part.
#[derive(Clone, Copy)]
pub(crate) struct TbsInput<'a> {
    pub(crate) serial: &'a [u8],
    pub(crate) issuer: NameRef<'a>,
    pub(crate) subject: NameRef<'a>,
    pub(crate) validity: &'a SigningWindow,
    pub(crate) spki: &'a [u8],
    pub(crate) algorithm: &'a [u8],
    pub(crate) extensions: &'a [Extension],
}

impl Issuance<'_> {
    /// Encode and check before a local or external signer sees the bytes.
    pub(crate) fn checked_tbs<E>(
        &self,
        algorithm: crate::x509::SignatureAlgorithm,
        inspect: impl FnOnce(
            &SubjectAltNames<'_>,
            bool,
            &ExtendedKeyUsage,
            Option<&NameConstraints>,
        ) -> Result<(), E>,
    ) -> Result<crate::x509::Tbs<super::Certificate>, E>
    where
        E: From<Error>,
    {
        crate::x509::Tbs::encode(algorithm, |sig_algid| {
            let tbs = encode_tbs(TbsInput {
                serial: self.serial.magnitude(),
                issuer: self.issuer.encoded(),
                subject: self.subject.encoded(),
                validity: &self.validity,
                spki: &self.key.to_spki_der(),
                algorithm: sig_algid,
                extensions: self.extensions,
            });
            let algorithm = AlgorithmIdentifier::from_der(sig_algid).map_err(Error::from)?;
            let frame = Frame::read_tbs(&tbs, &algorithm)?;
            SignatureAlgorithmIdentifier::read(&algorithm)?;
            let key = read_subject_key(frame.spki)?;
            // An alternative name that only this crate cannot read is no fault of the certificate, and
            // others can. `SubjectAltNames::check_for_signing` has looked at all the names beside it.
            let (contents, _) =
                frame.contents(|extension, error| match (Kind::of(extension.id), error) {
                    (Kind::San, Error::UnsupportedName) => Ok(()),
                    (_, error) => Err(error),
                })?;
            check_usage(contents.usage, &key).map_err(AdmissionError::x509)?;
            // Readers put up with these. Nobody has to sign them.
            contents.ski.transpose()?;
            contents.scts.transpose()?;
            // RFC 5280 §§4.2.1.1-2 require both key identifiers to be non-critical.
            // A relying party's role is not an issuance profile. Private critical
            // extensions and the deliberate poison of a precertificate remain possible.
            for extension in contents.critical {
                if matches!(extension.kind.criticality(), Criticality::Never) {
                    return Err(ExtensionsField::Certificate
                        .breaks(ExtensionsRule::Critical)
                        .into());
                }
            }
            inspect(
                &contents.san,
                contents.ca_only,
                &contents.eku,
                contents.names.as_ref(),
            )?;
            Ok(tbs)
        })
    }
}

pub(crate) fn encode_tbs(input: TbsInput<'_>) -> Vec<u8> {
    let TbsInput {
        serial,
        issuer,
        subject,
        validity,
        spki,
        algorithm,
        extensions,
    } = input;
    let mut body = Vec::new();
    body.extend_from_slice(&encode_context::<0>(&encode_integer(&[Version::V3 as u8]))); // version v3
    body.extend_from_slice(&encode_integer(serial));
    body.extend_from_slice(algorithm);
    body.extend_from_slice(issuer.as_bytes());
    body.extend_from_slice(&validity.0);
    body.extend_from_slice(subject.as_bytes());
    body.extend_from_slice(spki);
    // RFC 5280 §4.1.2.9: `Extensions ::= SEQUENCE SIZE (1..MAX)` - a
    // present-but-empty extensions block is malformed (and the parser
    // rejects it), so omit the OPTIONAL `[3]` field entirely when the
    // caller supplies no extensions.
    if !extensions.is_empty() {
        body.extend_from_slice(&extension::encode_extensions_field(extensions));
    }
    encode_sequence(&body)
}
