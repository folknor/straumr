//! Reading a certificate that came with an OCSP response and may belong to its signer.
//!
//! Such a certificate vouches for an answer that can revoke another one. So it is told apart
//! whether it is another's and says nothing, whether it is the signer's and has to be refused, and
//! whether it is the signer's with a fault that has no part in its authority: such a signer can
//! still revoke, and vouches for nobody. The layer that checks the response decides by that.
use super::admission::{AdmissionError, CertificateRef, check_positive};
use super::frame::{self, Frame};
use super::tbs::Tbs;
use super::{Certificate, CertificateInspection};
use crate::x509::extension::Kind;
use crate::x509::fault::NameField;
use crate::x509::signed::Envelope;
use crate::x509::{Error, Fault, Name, NameRef, ParseBudget, SpkiRef};

impl Kind<'_> {
    /// Whether it says who may sign OCSP responses, or whether that one is to be checked for
    /// revocation itself.
    fn authorizes_responder(self) -> bool {
        match self {
            Self::Basic | Self::Usage | Self::Extended | Self::NoCheck => true,
            Self::San
            | Self::Names
            | Self::Policies
            | Self::Mappings
            | Self::Constraints
            | Self::InhibitAny
            | Self::SubjectKey
            | Self::AuthorityKey
            | Self::DistributionPoints
            | Self::Sct
            | Self::Poison
            | Self::Unknown(_) => false,
        }
    }
}

type WithFault<'a> = (CertificateRef<'a>, Option<Error>);

impl CertificateInspection {
    /// An unrelated embedded certificate is never a verification key. Inspect
    /// the name and key bits before spending work on extensions and key import.
    ///
    /// Beside the certificate comes the first fault that says nothing about the authority of a
    /// responder: in an extension that is not critical, or a serial number of zero. It must
    /// not hide what the responder has revoked.
    pub(in crate::x509) fn candidate<'a>(
        der: &'a [u8],
        named: impl FnOnce(NameRef<'a>, &'a [u8]) -> bool,
    ) -> Result<Option<Result<WithFault<'a>, AdmissionError>>, Error> {
        let envelope = Envelope::from_der(der)?;
        let tbs = Tbs::read(envelope.tbs)?;
        let issuer = Name::from_field(NameField::Issuer, tbs.issuer.as_bytes())?;
        let validity = tbs.validity()?;
        let subject = Name::from_field(NameField::Subject, tbs.subject.as_bytes())?;
        let spki = SpkiRef::from_der(tbs.spki)?;
        if !named(tbs.subject, spki.key_bits()) {
            return Ok(None);
        }
        frame::count_strict_read();
        let mut fault = None;
        let fields = || {
            ParseBudget::STANDARD.der(der.len())?;
            let signed = envelope.signed()?;
            let serial = tbs.serial()?;
            if !Envelope::agrees(tbs.algorithm, envelope.algorithm) {
                return Err(Error::Malformed(Fault::SignatureAlgorithms));
            }
            let frame = Frame::finish(tbs, serial, validity, (issuer, subject), spki)?;
            Certificate::complete(der, frame, signed, |extension, error| {
                if extension.critical || Kind::of(extension.id).authorizes_responder() {
                    return Err(error);
                }
                fault.get_or_insert(error);
                Ok(())
            })
        };
        let cert = fields()
            .map_err(AdmissionError::Fields)
            .and_then(CertificateRef::with_key);
        Ok(Some(cert.map(|cert| {
            if let Err(serial) = check_positive(&cert.fields.serial) {
                fault.get_or_insert(serial.x509());
            }
            (cert, fault)
        })))
    }
}
