//! Strict decoding for path validation. Borrow signed bytes and identities
//! from the input so signature checks and name linking never re-encode them.
use super::*;
use crate::signature_registry::{SignaturePolicy, Use};
use crate::tls::pki::profile::CaRole;
use crate::x509::extension::ExtensionRef;
use crate::x509::fault::ExtensionsRule;
use crate::x509::read_subject;
use crate::x509::{KeyUsageBit, Time, UnsupportedExtension, ValidityError};
use straumr_crypto::keys::AnyPublicKey;

#[cfg(test)]
std::thread_local! {
    /// How many certificates this thread has read strictly.
    pub(crate) static STRICT_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[derive(Debug)]
pub(crate) struct ParsedCert<'a> {
    pub key: AnyPublicKey,
    pub fields: CertFields<'a>,
    _checked: (),
}

/// Which checks belong here. Trust, issuer links and signature policy depend
/// on a path or a handshake and are checked with that evidence.
#[derive(Clone, Copy)]
enum CertificateUse {
    Inspection,
    Anchor,
    Identity,
    Peer,
}

/// A machine owns the time check only for a path to its own anchor.
/// On a supplied path the same leaf must also pass our validity check.
#[derive(Clone, Copy)]
pub(crate) enum ValidityCheck<'a> {
    At(&'a Time),
    Platform,
}

#[derive(Clone, Copy)]
pub(crate) enum PeerRole<'a> {
    Unchecked(&'a SignaturePolicy),
    Leaf(&'a SignaturePolicy, ValidityCheck<'a>),
    Intermediate(&'a SignaturePolicy, ValidityCheck<'a>),
    Responder(&'a Time),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum AdmissionError {
    Fields(Error),
    Key(Error),
    Forbidden(KeyUsageBit),
    Serial,
}

pub(crate) enum PeerError {
    Read(AdmissionError),
    Critical(UnsupportedExtension),
    Validity(ValidityError),
}

impl AdmissionError {
    /// An identity may carry an issuer whose algorithm we do not know.
    /// An actual violation is final. If decoding failed earlier, still
    /// enforce the rules on every field we can read.
    pub(crate) fn check_identity(self, cert: &Certificate) -> Result<(), Error> {
        match self {
            Self::Forbidden(_) | Self::Serial => Err(self.x509()),
            Self::Fields(_) | Self::Key(_) => {
                CertificateUse::Identity
                    .check_serial(&cert.serial_number()?)
                    .map_err(Self::x509)?;
                if let Ok(key) = cert.subject_public_key()
                    && !crate::x509::extension::usage_rules(&key).is_empty()
                {
                    check_usage(cert.key_usage()?, &key).map_err(Self::x509)?;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn x509(self) -> Error {
        match self {
            Self::Fields(error) | Self::Key(error) => error,
            Self::Forbidden(_) => Error::Malformed(Fault::MlDsaKeyUsage),
            Self::Serial => Error::Malformed(Fault::SerialZero),
        }
    }
}

impl CertificateUse {
    fn check_serial(self, serial: &SerialNumber) -> Result<(), AdmissionError> {
        // RFC 5280 §4.1.2.2. Locally installed roots can predate this rule.
        match self {
            Self::Inspection | Self::Anchor => Ok(()),
            Self::Identity | Self::Peer if serial.is_positive() => Ok(()),
            Self::Identity | Self::Peer => Err(AdmissionError::Serial),
        }
    }
}

fn check_usage(usage: KeyUsage, key: &AnyPublicKey) -> Result<(), AdmissionError> {
    match usage.forbidden_for(key) {
        Some(bit) => Err(AdmissionError::Forbidden(bit)),
        None => Ok(()),
    }
}

impl<'a> ParsedCert<'a> {
    pub(crate) fn anchor(der: &'a [u8]) -> Result<Self, AdmissionError> {
        Self::admit(der, CertificateUse::Anchor)
    }

    pub(crate) fn identity(der: &'a [u8]) -> Result<Self, AdmissionError> {
        Self::admit(der, CertificateUse::Identity)
    }

    fn admit(der: &'a [u8], purpose: CertificateUse) -> Result<Self, AdmissionError> {
        let fields = Certificate::decode_fields(der).map_err(AdmissionError::Fields)?;
        let key = fields.subject_key().map_err(AdmissionError::Key)?;
        check_usage(fields.usage, &key)?;
        purpose.check_serial(&fields.serial)?;
        Ok(Self {
            key,
            fields,
            _checked: (),
        })
    }

    pub(crate) fn peer(der: &'a [u8], role: PeerRole<'_>) -> Result<Self, PeerError> {
        use PeerRole::*;
        let cert = Self::admit(der, CertificateUse::Peer).map_err(PeerError::Read)?;
        let (usage, authority, validity) = match role {
            Unchecked(policy) => (Some((Use::Handshake, policy)), None, None),
            Leaf(policy, time) => (
                Some((Use::Handshake, policy)),
                Some(CaRole::Leaf),
                Some(time),
            ),
            Intermediate(policy, time) => (
                Some((Use::Chain, policy)),
                Some(CaRole::Intermediate),
                Some(time),
            ),
            // The signature on the response must pass policy under this key.
            Responder(now) => (
                None,
                Some(CaRole::OcspResponder),
                Some(ValidityCheck::At(now)),
            ),
        };
        if let Some((usage, policy)) = usage {
            policy
                .admit_key(usage, &cert.key)
                .map_err(|error| PeerError::Read(AdmissionError::Key(error)))?;
        }
        if let Some(authority) = authority {
            authority
                .check_critical_extensions(&cert.fields)
                .map_err(PeerError::Critical)?;
        }
        if let Some(ValidityCheck::At(now)) = validity {
            cert.valid_at(now).map_err(PeerError::Validity)?;
        }
        Ok(cert)
    }

    pub(crate) fn valid_at(&self, now: &Time) -> Result<(), ValidityError> {
        self.fields.validity.check(now)
    }
}

/// The key moves to the handshake independently of the authenticated fields.
pub(crate) struct CertFields<'a> {
    pub der: &'a [u8],
    pub tbs: &'a [u8],
    pub algorithm: SignatureAlgorithmIdentifier<'a>,
    pub signature: &'a [u8],
    pub serial: SerialNumber,
    names: Names<'a>,
    pub validity: Validity,

    pub common_names: Vec<String>,
    pub subject_emails: Vec<String>,
    spki: SubjectKeyInfo<'a>,
    pub usage: KeyUsage,
    pub constraints: CaConstraints,
    pub policies: Policies,
    pub san: SubjectAltNames<'a>,
    pub critical: Vec<CriticalExtension<'a>>,
    pub ocsp_nocheck: bool,
}

/// Constructed only after the two Name elements have been validated.
struct Names<'a> {
    issuer: ValidatedName<'a>,
    subject: ValidatedName<'a>,
}
struct ValidatedName<'a>(&'a [u8]);
struct SubjectKeyInfo<'a>(&'a [u8]);

impl<'a> CertFields<'a> {
    pub(crate) fn issuer_der(&self) -> &'a [u8] {
        self.names.issuer.0
    }
    pub(crate) fn subject_der(&self) -> &'a [u8] {
        self.names.subject.0
    }
    pub(crate) fn spki_der(&self) -> &'a [u8] {
        self.spki.0
    }
    pub(crate) fn self_issued(&self) -> bool {
        super::same_name(self.issuer_der(), self.subject_der())
    }
}

impl core::fmt::Debug for CertFields<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertFields").finish_non_exhaustive()
    }
}

/// What a certificate says whatever algorithms it uses. [`Frame::read`] is the one
/// place for the rules about that, for [`Certificate::check_well_formed`], for
/// strict decoding, and by its half [`Frame::read_tbs`] for what is to be signed.
pub(super) struct Frame<'a> {
    version: Version,
    serial: SerialNumber,
    issuer: &'a [u8],
    validity: Validity,
    subject: &'a [u8],
    common_names: Vec<String>,
    subject_emails: Vec<String>,
    spki: &'a [u8],
    pub(super) extensions: Extensions<'a>,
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
    fn contents(
        &self,
        faulty: impl Fn(Kind<'_>, Error) -> Result<(), Error>,
    ) -> Result<(Contents<'a>, CaStatus), Error> {
        let mut contents = Contents::default();
        for extension in self.extensions.iter() {
            contents
                .extension(extension)
                .or_else(|error| faulty(Kind::of(extension.id), error))?;
        }
        let status = contents.status.unwrap_or_else(|| self.version.unstated());
        if self.subject == EMPTY_NAME {
            check_empty_subject(status, contents.usage)?;
        }
        Ok((contents, status))
    }

    /// Reads a `TBSCertificate` that is signed, or is to be, under `algorithm`.
    fn read_tbs(tbs: &'a [u8], algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
        let tbs = Tbs::read(tbs)?;
        let serial = tbs.serial()?;
        if tbs.algorithm != *algorithm {
            return Err(Error::Malformed(Fault::SignatureAlgorithms));
        }
        let validity = tbs.validity()?;
        if tbs.issuer == EMPTY_NAME {
            return Err(NameField::Issuer.breaks(NameRule::Empty));
        }
        if !validity.is_ordered() {
            return Err(Error::Malformed(Fault::ValidityOrder));
        }
        let (common_names, subject_emails) = read_subject(&mut Reader::new(tbs.subject))?;
        if SubjectPublicKeyInfo::from_der(tbs.spki)?.key().is_empty() {
            return Err(Error::Malformed(Fault::EmptyPublicKey));
        }
        let extensions = tbs.extensions()?;
        if tbs.subject == EMPTY_NAME {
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
            common_names,
            subject_emails,
            spki: tbs.spki,
            extensions,
        })
    }
}

/// Check the assembled bytes before a local or external signer sees them.
pub(in crate::x509::cert) fn check_tbs_for_signing(
    tbs: &[u8],
    sig_algid: &[u8],
) -> Result<(), Error> {
    let algorithm = AlgorithmIdentifier::from_der(sig_algid)?;
    let frame = Frame::read_tbs(tbs, &algorithm)?;
    SignatureAlgorithmIdentifier::read(&algorithm)?;
    let key = read_subject_key(frame.spki)?;
    // An alternative name that only this crate cannot read is no fault of the certificate, and
    // others can. `SubjectAltNames::check_for_signing` has looked at all the names beside it.
    let (contents, _) = frame.contents(|kind, error| match (kind, error) {
        (Kind::San, Error::UnsupportedName) => Ok(()),
        (_, error) => Err(error),
    })?;
    check_usage(contents.usage, &key).map_err(AdmissionError::x509)?;
    // RFC 5280 §§4.2.1.1-2 require both key identifiers to be non-critical.
    // A relying party's role is not an issuance profile. Private critical
    // extensions and the deliberate poison of a precertificate remain possible.
    for extension in contents.critical {
        if matches!(
            Kind::of(extension.id),
            Kind::SubjectKey | Kind::AuthorityKey
        ) {
            return Err(ExtensionsField::Certificate.breaks(ExtensionsRule::Critical));
        }
    }
    Ok(())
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
fn read_subject_key(spki: &[u8]) -> Result<AnyPublicKey, Error> {
    Ok(AnyPublicKey::from_spki_der_with_rsa_policy(
        spki,
        &straumr_crypto::rsa::RsaPolicy::LEGACY,
    )?)
}

/// Whether this crate can do what an extension asks of whoever relies on the certificate.
/// It is no fault of the certificate if not, and matters only where the extension is critical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Processing {
    Understood,
    /// Nobody here knows the extension, or something in it.
    Unsupported,
}

/// An extension that is marked critical. `CaRole::check_critical_extensions` judges it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CriticalExtension<'a> {
    pub id: Oid<'a>,
    pub processing: Processing,
}

/// The contents of the extensions this crate knows.
#[derive(Default)]
struct Contents<'a> {
    /// `None` without basicConstraints. What that means depends on the version.
    status: Option<CaStatus>,
    usage: KeyUsage,
    eku: ExtendedKeyUsage,
    names: Option<NameConstraints>,
    policies: Policies,
    san: SubjectAltNames<'a>,
    critical: Vec<CriticalExtension<'a>>,
    ocsp_nocheck: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct CaConstraints {
    pub status: CaStatus,
    pub names: Option<NameConstraints>,
    pub eku: ExtendedKeyUsage,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PolicyLimits {
    pub explicit: Option<u32>,
    pub mapping: Option<u32>,
    pub any: Option<u32>,
}

#[derive(Debug, Default)]
pub(crate) struct Policies {
    pub oids: Vec<PolicyOid>,
    pub mappings: Vec<PolicyMapping>,
    pub limits: PolicyLimits,
}

#[derive(Default)]
pub(crate) struct SubjectAltNames<'a> {
    pub count: usize,
    pub forms: GeneralNameForms,
    pub dns: Vec<&'a str>,
    pub ips: Vec<IpAddr>,
    pub emails: Vec<&'a str>,
    pub uris: Vec<&'a str>,
    pub directory: Vec<&'a [u8]>,
}

impl core::fmt::Debug for SubjectAltNames<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubjectAltNames").finish_non_exhaustive()
    }
}

impl<'a> SubjectAltNames<'a> {
    fn decode(&mut self, der: &'a [u8]) -> Result<Processing, Error> {
        let mut all = Processing::Understood;
        walk_general_names(der, |entry| {
            self.count += 1;
            self.forms.insert(entry.form);
            match entry.decode()? {
                DecodedName::Dns(name) => self.dns.push(name),
                DecodedName::Ip(ip) => self.ips.push(ip),
                DecodedName::Email(name) => self.emails.push(name),
                DecodedName::Uri(name) => self.uris.push(name),
                DecodedName::Directory(name) => self.directory.push(name),
                DecodedName::Unsupported => all = Processing::Unsupported,
            }
            Ok(())
        })?;
        Ok(all)
    }

    /// Refuses, for whoever signs, a value with an entry that no strict reader
    /// takes, or with a directoryName that is blank. What only this crate cannot
    /// read passes, because others can: a form it does not know, or a directoryName
    /// with an attribute it does not support.
    pub(in crate::x509) fn check_for_signing(der: &'a [u8]) -> Result<(), Error> {
        let checked = walk_general_names(der, |entry| {
            if let DecodedName::Directory(name) = entry.decode()? {
                Name::from_checked_der(name).check_for_signing(NameField::AltName)?;
            }
            Ok(())
        });
        match checked {
            Err(Error::UnsupportedName) => Ok(()),
            checked => checked,
        }
    }
}

impl<'a> CertFields<'a> {
    /// The caller applies its active key policy after structural decoding.
    pub(crate) fn subject_key(&self) -> Result<AnyPublicKey, Error> {
        read_subject_key(self.spki_der())
    }

    /// [`Certificate::verify_signature_with`] without reading the certificate again. That the
    /// two algorithms are the same, and that there is a signature, is settled by now.
    pub(crate) fn verify_signature_with(&self, issuer: &AnyPublicKey) -> Result<(), Error> {
        crate::signature_registry::verify(issuer, &self.algorithm, self.tbs, self.signature)
    }

    pub(crate) fn into_certificate(self) -> Certificate {
        Certificate::owned(self.der.to_vec())
    }
}

impl<'a> Contents<'a> {
    fn extension(&mut self, extension: ExtensionRef<'a>) -> Result<(), Error> {
        let value = extension.value;
        // Each arm says whether all of it can be acted on, so that nothing is passed over
        // in a critical one without a word.
        let processing = match Kind::of(extension.id) {
            Kind::Basic => {
                self.status = Some((BASIC_CONSTRAINTS.decode)(value)?);
                Processing::Understood
            }
            Kind::Usage => {
                self.usage = (KEY_USAGE.decode)(value)?;
                Processing::Understood
            }
            Kind::Extended => {
                self.eku = (EXT_KEY_USAGE.decode)(value)?;
                Processing::Understood
            }
            // A constraint on a form that cannot be matched is met too: path validation
            // refuses every certificate below that has a name of that form.
            Kind::Names => {
                self.names = Some((NAME_CONSTRAINTS.decode)(value)?);
                Processing::Understood
            }
            Kind::Policies => {
                let processing;
                (self.policies.oids, processing) = (CERTIFICATE_POLICIES.decode)(value)?;
                processing
            }
            Kind::Mappings => {
                self.policies.mappings = (POLICY_MAPPINGS.decode)(value)?;
                Processing::Understood
            }
            Kind::Constraints => {
                let counters = (POLICY_CONSTRAINTS.decode)(value)?.counters();
                self.policies.limits.explicit = counters.require_explicit;
                self.policies.limits.mapping = counters.inhibit_mapping;
                Processing::Understood
            }
            Kind::InhibitAny => {
                self.policies.limits.any = Some((INHIBIT_ANY_POLICY.decode)(value)?);
                Processing::Understood
            }
            Kind::San => self.san.decode(value)?,
            // Only a DER NULL exempts a responder from CRL checks.
            Kind::NoCheck if value == [5, 0] => {
                self.ocsp_nocheck = true;
                Processing::Understood
            }
            Kind::NoCheck
            | Kind::SubjectKey
            | Kind::AuthorityKey
            | Kind::DistributionPoints
            | Kind::Sct
            | Kind::Poison
            | Kind::Unknown(_) => Processing::Unsupported,
        };
        if extension.critical {
            self.critical.push(CriticalExtension {
                id: extension.id,
                processing,
            });
        }
        Ok(())
    }
}

impl Certificate {
    #[cfg(test)]
    pub(crate) fn sans(&self) -> Result<SubjectAltNames<'_>, Error> {
        let mut san = SubjectAltNames::default();
        if let Some(names) = self.checked_extensions()?.get(Kind::San.oid()) {
            san.decode(names.value)?;
        }
        Ok(san)
    }

    pub(crate) fn decode_checked(der: &[u8]) -> Result<ParsedCert<'_>, Error> {
        ParsedCert::admit(der, CertificateUse::Inspection).map_err(AdmissionError::x509)
    }

    /// Everything but the subject's key, which can fail for other reasons.
    pub(crate) fn decode_fields(der: &[u8]) -> Result<CertFields<'_>, Error> {
        #[cfg(test)]
        STRICT_READS.set(STRICT_READS.get() + 1);
        let (frame, signed) = Frame::read(der)?;
        let (contents, status) = frame.contents(|_, error| Err(error))?;
        Ok(CertFields {
            der,
            tbs: signed.tbs(),
            algorithm: signed.algorithm()?,
            signature: signed.signature(),
            serial: frame.serial,
            names: Names {
                issuer: ValidatedName(frame.issuer),
                subject: ValidatedName(frame.subject),
            },
            validity: frame.validity,
            common_names: frame.common_names,
            subject_emails: frame.subject_emails,
            spki: SubjectKeyInfo(frame.spki),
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
        })
    }
}
