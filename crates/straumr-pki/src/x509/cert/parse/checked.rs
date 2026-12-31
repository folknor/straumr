//! Strict decoding for path validation. Borrow signed bytes and identities
//! from the input so signature checks and name linking never re-encode them.
use super::*;
use crate::pki::profile::CaRole;
use crate::signature_registry::{SignaturePolicy, Use};
use crate::x509::extension::ExtensionRef;
use crate::x509::fault::ExtensionsRule;
use crate::x509::{KeyUsageBit, Time, UnsupportedExtension, ValidityError};
use straumr_crypto::keys::AnyPublicKey;

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    /// How many certificates this thread has read strictly.
    pub static STRICT_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Strictly decoded fields and subject key borrowing the original bytes.
#[derive(Debug)]
pub struct CertificateRef<'a> {
    pub(crate) key: AnyPublicKey,
    pub(crate) fields: CertFields<'a>,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    pub(crate) fn check_identity(self, cert: &CertificateInspection) -> Result<(), Error> {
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

impl<'a> CertificateRef<'a> {
    pub(crate) fn anchor(der: &'a [u8]) -> Result<Self, AdmissionError> {
        Self::admit(der, CertificateUse::Anchor)
    }

    pub(crate) fn identity(der: &'a [u8]) -> Result<Self, AdmissionError> {
        Self::admit(der, CertificateUse::Identity)
    }

    fn admit(der: &'a [u8], purpose: CertificateUse) -> Result<Self, AdmissionError> {
        let fields = Certificate::decode_fields(der).map_err(AdmissionError::Fields)?;
        Self::with_key(fields, purpose)
    }
    fn with_key(fields: CertFields<'a>, purpose: CertificateUse) -> Result<Self, AdmissionError> {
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
            Unchecked(policy) => (Some((Use::Proof, policy)), None, None),
            Leaf(policy, time) => (Some((Use::Proof, policy)), Some(CaRole::Leaf), Some(time)),
            Intermediate(policy, time) => (
                Some((Use::Chain, policy)),
                Some(CaRole::Intermediate),
                Some(time),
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
    pub signed: crate::x509::signed::SignatureInput<'a>,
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
    pub(super) ski: Option<Informative<crate::x509::KeyIdentifier>>,
    pub(super) scts: Option<Informative<crate::x509::SctList>>,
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
        super::same_name(self.issuer_der(), self.subject_der())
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
    spki: SpkiRef<'a>,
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
    fn contents(
        &self,
        mut faulty: impl FnMut(ExtensionRef<'a>, Error) -> Result<(), Error>,
    ) -> Result<(Contents<'a>, CaStatus), Error> {
        let mut contents = Contents::default();
        for extension in self.extensions.iter() {
            contents
                .extension(extension)
                .or_else(|error| faulty(extension, error))?;
        }
        let status = contents.status.unwrap_or_else(|| self.version.unstated());
        if self.subject.is_empty() {
            check_empty_subject(status, contents.usage)?;
        }
        Ok((contents, status))
    }

    /// Reads a `TBSCertificate` that is signed, or is to be, under `algorithm`.
    fn read_tbs(tbs: &'a [u8], algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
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
    fn finish(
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

/// Check the assembled bytes before a local or external signer sees them.
pub(in crate::x509::cert) fn check_tbs_for_signing<E>(
    tbs: &[u8],
    sig_algid: &[u8],
    inspect: impl FnOnce(
        &SubjectAltNames<'_>,
        bool,
        &ExtendedKeyUsage,
        Option<&NameConstraints>,
    ) -> Result<(), E>,
) -> Result<(), E>
where
    E: From<Error>,
{
    let algorithm = AlgorithmIdentifier::from_der(sig_algid).map_err(Error::from)?;
    let frame = Frame::read_tbs(tbs, &algorithm)?;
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
    )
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
fn read_subject_key(spki: SpkiRef<'_>) -> Result<AnyPublicKey, Error> {
    Ok(AnyPublicKey::parse_spki(spki.as_bytes())?)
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
    pub kind: Kind<'a>,
    pub processing: Processing,
}

/// What an extension says that has no part in trust, or what is wrong with it. Only whoever
/// asks for it is told of the fault.
pub(super) type Informative<T> = Result<T, Error>;

/// A critical extension has to be understood, so there the fault is one of the certificate.
fn informative<T>(read: Result<T, Error>, critical: bool) -> Result<Informative<T>, Error> {
    match read {
        Err(error) if critical => Err(error),
        read => Ok(read),
    }
}

/// The contents of the extensions this crate knows.
#[derive(Default)]
pub(super) struct Contents<'a> {
    /// `None` without basicConstraints. What that means depends on the version.
    pub(super) status: Option<CaStatus>,
    pub(super) usage: KeyUsage,
    pub(super) eku: ExtendedKeyUsage,
    pub(super) names: Option<NameConstraints>,
    pub(super) policies: Policies,
    pub(super) san: SubjectAltNames<'a>,
    pub(super) critical: Vec<CriticalExtension<'a>>,
    pub(super) ocsp_nocheck: bool,
    pub(super) ca_only: bool,
    pub(super) ski: Option<Informative<crate::x509::KeyIdentifier>>,
    pub(super) scts: Option<Informative<crate::x509::SctList>>,
    pub(super) counters: Option<PolicyConstraints>,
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
    pub(super) count: Option<core::num::NonZeroUsize>,
    pub forms: GeneralNameForms,
    pub dns: Vec<PresentedDns<&'a str>>,
    pub ips: Vec<IpAddr>,
    pub emails: Vec<&'a str>,
    pub uris: Vec<&'a str>,
    pub directory: Vec<Name>,
    /// There is a directoryName with an attribute that this crate does not read. A strict
    /// reader refuses the certificate for it. Whoever issues one cannot hold that name to a
    /// constraint.
    pub unread_directory: bool,
}

impl core::fmt::Debug for SubjectAltNames<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubjectAltNames").finish_non_exhaustive()
    }
}

impl<'a> SubjectAltNames<'a> {
    pub(crate) fn len(&self) -> usize {
        self.count.map_or(0, core::num::NonZeroUsize::get)
    }
    pub(crate) fn present(&self) -> bool {
        self.count.is_some()
    }

    fn decode(&mut self, der: &'a [u8]) -> Result<Processing, Error> {
        let mut all = Processing::Understood;
        walk_general_names(der, |entry| {
            self.count = core::num::NonZeroUsize::new(self.len() + 1);
            self.forms.insert(entry.form);
            let decoded = entry.decode();
            self.unread_directory |= matches!(decoded, Err(Error::UnsupportedName));
            match decoded? {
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
            match entry.decode()? {
                DecodedName::Directory(name) => {
                    name.check_for_signing(NameField::AltName)?;
                }
                DecodedName::Dns(name) => {
                    crate::x509::DnsPattern::encoded(name.encoded())?;
                }
                DecodedName::Email(name) => {
                    crate::x509::Mailbox::parse(name)?;
                }
                DecodedName::Uri(name) => {
                    crate::x509::Uri::parse(name)?;
                }
                _ => {}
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
    fn subject_key(&self) -> Result<AnyPublicKey, Error> {
        read_subject_key(self.spki_der())
    }

    /// [`Certificate::verify_signature_with`] without reading the certificate again. That the
    /// two algorithms are the same, and that there is a signature, is settled by now.
    pub(crate) fn verify_signature_with(&self, issuer: &AnyPublicKey) -> Result<(), Error> {
        self.signed.verify(issuer)
    }
}

#[derive(Clone, Copy)]
enum Criticality {
    Critical,
    Ordinary,
    Never,
}

/// One decision for decoding, writing and processing a certificate extension.
/// A decoder can further refuse processing for an unknown qualifier or name.
macro_rules! registry {
    ($out:ident, $value:ident, $marked:ident; $($kind:ident $id:ident $critical:ident $ca:literal $decode:block)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Kind<'a> { $($kind,)+ Unknown(Oid<'a>) }
        impl<'a> Kind<'a> {
            #[deny(unreachable_patterns)]
            pub(crate) fn of(id: Oid<'a>) -> Self {
                match id { $(oid::$id =>  Self::$kind,)+ id => Self::Unknown(id) }
            }
            pub(crate) const fn oid(self) -> Oid<'a> {
                match self { $(Self::$kind => oid::$id,)+ Self::Unknown(id) => id }
            }
            fn criticality(self) -> Criticality {
                match self { $(Self::$kind => Criticality::$critical,)+ Self::Unknown(_) => Criticality::Ordinary }
            }
            pub(crate) fn write_critical(self) -> bool { matches!(self.criticality(), Criticality::Critical) }
            fn decode(
                self,
                $out: &mut Contents<'a>,
                $value: &'a [u8],
                $marked: bool,
            ) -> Result<Processing, Error> {
                match self {
                    $(Self::$kind => { $out.ca_only |= $ca; $decode },)+
                    Self::Unknown(_) => Ok(Processing::Unsupported),
                }
            }
        }
        #[test]
        fn certificate_identifiers_round_trip() {
            $(assert_eq!(Kind::of(Kind::$kind.oid()), Kind::$kind);)+
            let unknown = oid::CRL_NUMBER;
            assert_eq!(Kind::of(unknown),Kind::Unknown(unknown));
            assert_eq!(Kind::of(unknown).oid(),unknown);
        }
    }
}

use Processing::Understood;
registry! { out, value, critical;
    Basic BASIC_CONSTRAINTS Critical false {
        out.status = Some(parse_ca_status(value)?);
        Ok(Understood)
    }
    Usage KEY_USAGE Critical false {
        out.usage = parse_key_usage(value)?;
        Ok(Understood)
    }
    Extended EXT_KEY_USAGE Ordinary false {
        out.eku = parse_extended_key_usages(value)?;
        Ok(Understood)
    }
    San SUBJECT_ALT_NAME Ordinary false {
        out.san.decode(value)
    }
    Names NAME_CONSTRAINTS Critical true {
        out.names = Some(parse_name_constraints(value)?);
        Ok(Understood)
    }
    Policies CERTIFICATE_POLICIES Ordinary false {
        let (oids, processing) = parse_certificate_policies(value)?;
        out.policies.oids = oids;
        Ok(processing)
    }
    Mappings POLICY_MAPPINGS Critical true {
        out.policies.mappings = parse_policy_mappings(value)?;
        Ok(Understood)
    }
    Constraints POLICY_CONSTRAINTS Critical false {
        let constraints = parse_policy_constraints(value)?;
        let counters = constraints.counters();
        out.policies.limits.explicit = counters.require_explicit;
        out.policies.limits.mapping = counters.inhibit_mapping;
        out.counters = Some(constraints);
        Ok(Understood)
    }
    InhibitAny INHIBIT_ANY_POLICY Critical true {
        out.policies.limits.any = Some(parse_inhibit_any_policy(value)?);
        Ok(Understood)
    }
    NoCheck ID_PKIX_OCSP_NOCHECK Ordinary false {
        out.ocsp_nocheck = value == [5, 0];
        Ok(if out.ocsp_nocheck {
            Understood
        } else {
            Processing::Unsupported
        })
    }
    SubjectKey SUBJECT_KEY_IDENTIFIER Never false {
        out.ski = Some(informative(parse_subject_key_identifier(value), critical)?);
        Ok(Understood)
    }
    AuthorityKey AUTHORITY_KEY_IDENTIFIER Never false { Ok(Understood) }
    DistributionPoints CRL_DISTRIBUTION_POINTS Ordinary false { Ok(Understood) }
    Sct SCT_LIST Ordinary false {
        let list = crate::x509::sct::sct_list_from_extension(value);
        out.scts = Some(informative(list, critical)?);
        Ok(Understood)
    }
    Poison CT_POISON Critical false { Ok(Understood) }
}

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

impl<'a> Contents<'a> {
    pub(super) fn extension(&mut self, extension: ExtensionRef<'a>) -> Result<(), Error> {
        let kind = Kind::of(extension.id);
        let processing = kind.decode(self, extension.value, extension.critical)?;
        if extension.critical {
            self.critical.push(CriticalExtension { kind, processing });
        }
        Ok(())
    }
}

impl Certificate {
    pub(crate) fn decode_checked(der: &[u8]) -> Result<CertificateRef<'_>, Error> {
        CertificateRef::admit(der, CertificateUse::Inspection).map_err(AdmissionError::x509)
    }

    /// Everything but the subject's key, which can fail for other reasons.
    pub(crate) fn decode_fields(der: &[u8]) -> Result<CertFields<'_>, Error> {
        #[cfg(any(test, feature = "test-support"))]
        STRICT_READS.set(STRICT_READS.get() + 1);
        let (frame, signed) = Frame::read(der)?;
        Self::complete(der, frame, signed, |_, error| Err(error))
    }
    fn complete<'a>(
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
        #[cfg(any(test, feature = "test-support"))]
        STRICT_READS.set(STRICT_READS.get() + 1);
        let mut fault = None;
        let fields = || {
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
            .and_then(|fields| CertificateRef::with_key(fields, CertificateUse::Inspection));
        Ok(Some(cert.map(|cert| {
            if let Err(serial) = CertificateUse::Peer.check_serial(&cert.fields.serial) {
                fault.get_or_insert(serial.x509());
            }
            (cert, fault)
        })))
    }
}
