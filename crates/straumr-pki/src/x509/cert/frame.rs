//! Strict decoding for path validation. Borrow signed bytes and identities
//! from the input so signature checks and name linking never re-encode them.
use super::tbs::{Locations, Tbs};
use super::{CaStatus, Certificate, Version};
use crate::x509::extension::{
    Contents, CriticalExtension, ExtendedKeyUsage, ExtensionRef, Extensions, Informative,
    KeyIdentifier, KeyUsage, Kind, NameConstraints, Policies, PolicyConstraints, SubjectAltNames,
};
use crate::x509::fault::NameField;
use crate::x509::signed::{Envelope, SignatureInput, Signed};
use crate::x509::{Error, Fault, Name, NameRef, SctList, SerialNumber, SpkiRef, Validity};
use alloc::string::String;
use alloc::vec::Vec;
use straumr_crypto::der::AlgorithmIdentifier;
use straumr_crypto::keys::AnyPublicKey;

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    /// How many certificates this thread has read strictly.
    pub static STRICT_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

pub(super) fn count_strict_read() {
    #[cfg(any(test, feature = "test-support"))]
    STRICT_READS.set(STRICT_READS.get() + 1);
}

#[derive(Clone, Debug)]
pub(crate) struct CaConstraints {
    pub status: CaStatus,
    pub names: Option<NameConstraints>,
    pub eku: ExtendedKeyUsage,
}

/// The key moves to the handshake independently of the authenticated fields.
pub(crate) struct CertFields<'a> {
    pub der: &'a [u8],
    pub signed: SignatureInput<'a>,
    pub serial: SerialNumber,
    names: Names<'a>,
    pub validity: Validity,

    pub(super) decoded_names: (Name, Name),
    pub common_names: Vec<String>,
    pub subject_emails: Vec<String>,
    spki: SpkiRef<'a>,
    pub usage: KeyUsage,
    pub constraints: CaConstraints,
    pub policies: Policies,
    pub san: SubjectAltNames<'a>,
    pub critical: Vec<CriticalExtension<'a>>,
    pub ocsp_nocheck: bool,
    pub ca_only: bool,
    pub(super) ski: Option<Informative<KeyIdentifier>>,
    pub(super) scts: Option<Informative<SctList>>,
    pub(super) counters: Option<PolicyConstraints>,
    pub(super) extensions: Extensions<'a>,
    pub(super) locations: Locations,
    pub(super) tbs: core::ops::Range<usize>,
    pub(super) prefix: &'a [u8],
    pub(super) bits: &'a [u8],
    pub(super) version: Version,
    pub(crate) broken_hash: Result<bool, Error>,
}

/// Constructed only after the two Name elements have been validated.
struct Names<'a> {
    issuer: NameRef<'a>,
    subject: NameRef<'a>,
}

impl<'a> CertFields<'a> {
    pub(crate) fn issuer(&self) -> &Name {
        &self.decoded_names.0
    }
    pub(crate) fn subject(&self) -> &Name {
        &self.decoded_names.1
    }
    pub(crate) fn issuer_der(&self) -> NameRef<'a> {
        self.names.issuer
    }
    pub(crate) fn subject_der(&self) -> NameRef<'a> {
        self.names.subject
    }
    pub(crate) fn spki_der(&self) -> SpkiRef<'a> {
        self.spki
    }
    pub(crate) fn self_issued(&self) -> bool {
        self.issuer_der() == self.subject_der()
    }
}

impl core::fmt::Debug for CertFields<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertFields").finish_non_exhaustive()
    }
}

/// What a certificate says whatever algorithms it uses. [`Frame::read`] is the one
/// place for the rules about that, for [`CertificateInspection::check_well_formed`], for
/// strict decoding, and by its half [`Frame::read_tbs`] for what is to be signed.
pub(super) struct Frame<'a> {
    version: Version,
    serial: SerialNumber,
    issuer: NameRef<'a>,
    validity: Validity,
    subject: NameRef<'a>,
    decoded_names: (Name, Name),
    common_names: Vec<String>,
    subject_emails: Vec<String>,
    pub(super) spki: SpkiRef<'a>,
    pub(super) extensions: Extensions<'a>,
    locations: Locations,
    prefix: &'a [u8],
    bits: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Reads the whole certificate. What was signed and the signature come beside it.
    pub(super) fn read(der: &'a [u8]) -> Result<(Self, Signed<'a>), Error> {
        let signed = Envelope::from_der(der)?.signed()?;
        Ok((
            Self::read_tbs(signed.tbs(), &signed.raw_algorithm())?,
            signed,
        ))
    }

    /// Strict reading and issuance interpret the same extensions, including
    /// the authority rules for an empty subject. `faulty` decides what becomes of one
    /// that cannot be read.
    pub(super) fn contents(
        &self,
        mut faulty: impl FnMut(ExtensionRef<'a>, Error) -> Result<(), Error>,
    ) -> Result<(Contents<'a>, CaStatus), Error> {
        let mut contents = Contents::default();
        for extension in self.extensions.iter() {
            contents
                .extension(extension)
                .or_else(|error| faulty(extension, error))?;
        }
        let status = self.version.ca_status(contents.role);
        if self.subject.is_empty() {
            check_empty_subject(status, contents.usage)?;
        }
        Ok((contents, status))
    }

    /// Reads a `TBSCertificate` that is signed, or is to be, under `algorithm`.
    pub(super) fn read_tbs(
        tbs: &'a [u8],
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self, Error> {
        let tbs = Tbs::read(tbs)?;
        let serial = tbs.serial()?;
        if !Envelope::agrees(tbs.algorithm, *algorithm) {
            return Err(Error::Malformed(Fault::SignatureAlgorithms));
        }
        let issuer = Name::from_field(NameField::Issuer, tbs.issuer.as_bytes())?;
        let validity = tbs.validity()?;
        let subject = Name::from_field(NameField::Subject, tbs.subject.as_bytes())?;
        let spki = SpkiRef::from_der(tbs.spki)?;
        Self::finish(tbs, serial, validity, (issuer, subject), spki)
    }
    pub(super) fn finish(
        tbs: Tbs<'a>,
        serial: SerialNumber,
        validity: Validity,
        decoded_names: (Name, Name),
        spki: SpkiRef<'a>,
    ) -> Result<Self, Error> {
        let bits = spki.key_bits();
        if bits.is_empty() {
            return Err(Error::Malformed(Fault::EmptyPublicKey));
        }
        let (common_names, subject_emails) = decoded_names.1.identities();
        let locations = tbs.locations();
        let (prefix, extensions) = Tbs::split_at_extensions(tbs.version, tbs.fields, tbs.rest)?;
        if tbs.subject.is_empty() {
            let names = extensions.get(Kind::San.oid());
            if !names.is_some_and(|names| names.critical) {
                return Err(Error::Malformed(Fault::EmptySubject));
            }
        }
        Ok(Self {
            version: tbs.version,
            serial,
            issuer: tbs.issuer,
            validity,
            subject: tbs.subject,
            decoded_names,
            common_names,
            subject_emails,
            spki,
            prefix,
            bits,
            locations,
            extensions,
        })
    }
}

/// Whoever signs certificates or CRLs is found by its subject, whatever stands in for
/// it. Not a rule of [`Frame::read_tbs`], since it goes by what extensions say.
fn check_empty_subject(status: CaStatus, usage: KeyUsage) -> Result<(), Error> {
    if status.needs_subject(usage) {
        return Err(Error::Malformed(Fault::NamelessAuthority));
    }
    Ok(())
}

/// The caller applies its active key policy after structural decoding.
pub(super) fn read_subject_key(spki: SpkiRef<'_>) -> Result<AnyPublicKey, Error> {
    Ok(AnyPublicKey::parse_spki(spki.as_bytes())?)
}

impl<'a> CertFields<'a> {
    /// The caller applies its active key policy after structural decoding.
    pub(super) fn subject_key(&self) -> Result<AnyPublicKey, Error> {
        read_subject_key(self.spki_der())
    }

    /// [`Certificate::verify_signature_with`] without reading the certificate again. That the
    /// two algorithms are the same, and that there is a signature, is settled by now.
    pub(crate) fn verify_signature_with(&self, issuer: &AnyPublicKey) -> Result<(), Error> {
        self.signed.verify(issuer)
    }
}

impl Certificate {
    /// Everything but the subject's key, which can fail for other reasons.
    pub(crate) fn decode_fields(der: &[u8]) -> Result<CertFields<'_>, Error> {
        count_strict_read();
        let (frame, signed) = Frame::read(der)?;
        Self::complete(der, frame, signed, |_, error| Err(error))
    }
    pub(super) fn complete<'a>(
        der: &'a [u8],
        frame: Frame<'a>,
        signed: Signed<'a>,
        faulty: impl FnMut(ExtensionRef<'a>, Error) -> Result<(), Error>,
    ) -> Result<CertFields<'a>, Error> {
        let (contents, status) = frame.contents(faulty)?;
        Ok(CertFields {
            der,
            signed: signed.input()?,
            serial: frame.serial,
            names: Names {
                issuer: frame.issuer,
                subject: frame.subject,
            },
            validity: frame.validity,
            decoded_names: frame.decoded_names,
            common_names: frame.common_names,
            subject_emails: frame.subject_emails,
            spki: frame.spki,
            usage: contents.usage,
            constraints: CaConstraints {
                status,
                names: contents.names,
                eku: contents.eku,
            },
            policies: contents.policies,
            san: contents.san,
            critical: contents.critical,
            ocsp_nocheck: contents.ocsp_nocheck,
            ca_only: contents.ca_only,
            ski: contents.ski,
            scts: contents.scts,
            counters: contents.counters,
            tbs: signed.envelope().tbs_range(der.len()),
            locations: frame.locations,
            extensions: frame.extensions,
            prefix: frame.prefix,
            bits: frame.bits,
            version: frame.version,
            broken_hash: crate::x509::sigalg::uses_broken_hash(&signed.raw_algorithm()),
        })
    }
}
