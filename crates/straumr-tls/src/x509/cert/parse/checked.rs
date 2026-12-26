//! Strict decoding for path validation. Borrow signed bytes and identities
//! from the input so signature checks and name linking never re-encode them.
use super::*;
use crate::x509::{EMPTY_NAME, SerialNumber, SignatureAlgorithmIdentifier, read_subject};
use straumr_crypto::keys::AnyPublicKey;

#[derive(Debug)]
pub(crate) struct ParsedCert<'a> {
    pub key: AnyPublicKey,
    pub fields: CertFields<'a>,
}

/// The key moves to the handshake independently of the authenticated fields.
pub(crate) struct CertFields<'a> {
    pub der: &'a [u8],
    pub tbs: &'a [u8],
    pub algorithm: SignatureAlgorithmIdentifier<'a>,
    pub signature: &'a [u8],
    pub serial: SerialNumber,
    pub issuer: &'a [u8],
    pub validity: Validity,
    pub subject: &'a [u8],
    pub self_issued: bool,
    pub common_name: Option<String>,
    pub subject_emails: Vec<String>,
    pub spki: &'a [u8],
    pub usage: KeyUsage,
    pub constraints: CaConstraints,
    pub policies: Policies,
    pub san: SubjectAltNames<'a>,
    pub critical: Vec<Oid<'a>>,
    pub ocsp_nocheck: bool,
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
    tbs: &'a [u8],
    sig_algid: &'a [u8],
    version: u8,
    serial: SerialNumber,
    issuer: &'a [u8],
    validity: Validity,
    subject: &'a [u8],
    common_name: Option<String>,
    subject_emails: Vec<String>,
    spki: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Reads the whole certificate and hands the identifier, critical flag and
    /// value of each extension to `extension`. The signature comes beside it.
    pub(super) fn read(
        der: &'a [u8],
        extension: impl FnMut(Oid<'a>, bool, &'a [u8]) -> Result<(), Error>,
    ) -> Result<(Self, &'a [u8]), Error> {
        let Parts {
            tbs,
            sig_algid,
            signature,
        } = Certificate::read_parts(der)?;
        if signature.is_empty() {
            return Err(Error::Malformed);
        }
        Ok((Self::read_tbs(tbs, sig_algid, extension)?, signature))
    }

    /// Reads a `TBSCertificate` that is signed, or is to be, under the
    /// `AlgorithmIdentifier` `sig_algid`.
    fn read_tbs(
        tbs: &'a [u8],
        sig_algid: &'a [u8],
        mut extension: impl FnMut(Oid<'a>, bool, &'a [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut seq = Reader::only_sequence(tbs)?;
        let version = Certificate::read_version(&mut seq)?;
        let serial = Certificate::read_serial(&mut seq)?;
        if seq.read_element()? != sig_algid {
            return Err(Error::Malformed);
        }
        let mut algorithm = Reader::new(sig_algid);
        read_opaque_algorithm(&mut algorithm)?;
        algorithm.finish()?;
        let issuer = seq.read_element()?;
        Name::skip(&mut Reader::new(issuer))?;
        let validity = Validity::decode(&mut seq)?;
        if issuer == EMPTY_NAME || !validity.is_ordered() {
            return Err(Error::Malformed);
        }
        let subject = seq.read_element()?;
        let (common_name, subject_emails) = read_subject(&mut Reader::new(subject))?;
        let spki = seq.read_element()?;
        let mut key = Reader::only_sequence(spki)?;
        read_opaque_algorithm(&mut key)?;
        if key.read_bit_string()?.is_empty() {
            return Err(Error::Malformed);
        }
        key.finish()?;
        let mut critical_san = false;
        Certificate::read_extensions(seq, version, |id, critical, value| {
            critical_san |= critical && id == oid::SUBJECT_ALT_NAME;
            extension(id, critical, value)
        })?;
        if subject == EMPTY_NAME && !critical_san {
            return Err(Error::Malformed);
        }
        Ok(Self {
            tbs,
            sig_algid,
            version,
            serial,
            issuer,
            validity,
            subject,
            common_name,
            subject_emails,
            spki,
        })
    }
}

/// Refuses, for whoever signs, a `TBSCertificate` that [`Certificate::parse_der`] would
/// refuse in a certificate. What an extension holds is left out, except that beside an
/// empty subject `basicConstraints` and `keyUsage` say whether it can be empty.
pub(in crate::x509::cert) fn check_tbs_for_signing(
    tbs: &[u8],
    sig_algid: &[u8],
) -> Result<(), Error> {
    let (mut constraints, mut usage) = (None, None);
    let frame = Frame::read_tbs(tbs, sig_algid, |id, _, value| {
        match id {
            oid::BASIC_CONSTRAINTS => constraints = Some(value),
            oid::KEY_USAGE => usage = Some(value),
            _ => {}
        }
        Ok(())
    })?;
    SignatureAlgorithmIdentifier::from_der(sig_algid)?;
    read_subject_key(frame.spki)?;
    if frame.subject == EMPTY_NAME {
        let status = constraints
            .map(parse_ca_status)
            .transpose()?
            .unwrap_or(CaStatus::EndEntity);
        let usage = usage.map(parse_key_usage).transpose()?.unwrap_or_default();
        check_empty_subject(status, usage)?;
    }
    Ok(())
}

/// Whoever signs certificates or CRLs is found by its subject, whatever stands in for
/// it. Not a rule of [`Frame::read_tbs`], since it goes by what extensions say.
fn check_empty_subject(status: CaStatus, usage: KeyUsage) -> Result<(), Error> {
    if status.needs_subject(usage) {
        return Err(Error::Malformed);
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

/// Reads past an `AlgorithmIdentifier`, whatever it names. Its parameters are
/// one element that nobody looks into.
fn read_opaque_algorithm(reader: &mut Reader<'_>) -> Result<(), Error> {
    let mut algorithm = reader.read_sequence()?;
    algorithm.read_oid()?;
    if !algorithm.is_empty() {
        algorithm.read_element()?;
    }
    Ok(algorithm.finish()?)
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
    critical: Vec<Oid<'a>>,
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
    pub mappings: Vec<(PolicyOid, PolicyOid)>,
    pub limits: PolicyLimits,
}

#[derive(Default)]
pub(crate) struct SubjectAltNames<'a> {
    pub count: usize,
    pub forms: GeneralNameForms,
    pub dns: Vec<&'a str>,
    pub ips: Vec<SanIp>,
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
    fn decode(&mut self, der: &'a [u8], critical: bool) -> Result<(), Error> {
        walk_general_names(der, |form, value| self.add(form, value, critical))
    }

    fn add(&mut self, form: Form, value: &'a [u8], critical: bool) -> Result<(), Error> {
        self.count += 1;
        self.forms.insert(form);
        match form {
            Form::Dns => self.dns.push(dns_san_name(value)?),
            Form::Ip => self.ips.push(ip_san_name(value)?),
            Form::Email => self.emails.push(ia5_san_name(value)?),
            Form::Uri => self.uris.push(ia5_san_name(value)?),
            Form::Directory => self.directory.push(directory_san_name(value)?),
            Form::RegisteredId | Form::Other | Form::X400 | Form::EdiParty => {
                check_unread_name(form, value)?;
                // Whoever cannot process a critical extension has to refuse it.
                if critical {
                    return Err(Error::UnsupportedName);
                }
            }
        }
        Ok(())
    }

    /// Refuses, for whoever signs, a value with an entry that no strict reader
    /// takes, or with a directoryName that is blank. What only this crate cannot
    /// read passes, because others can: a form it does not know in a critical
    /// extension, or a directoryName with an attribute it does not support.
    pub(in crate::x509::cert) fn check_for_signing(der: &'a [u8]) -> Result<(), Error> {
        let mut names = Self::default();
        let checked = walk_general_names(der, |form, value| {
            names.add(form, value, false)?;
            if form == Form::Directory {
                Name::from_der(directory_san_name(value)?)?.check_for_signing()?;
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
        read_subject_key(self.spki)
    }

    pub(crate) fn into_certificate(self) -> Certificate {
        Certificate {
            der: self.der.to_vec(),
        }
    }
}

impl<'a> Contents<'a> {
    fn extension(&mut self, id: Oid<'a>, critical: bool, value: &'a [u8]) -> Result<(), Error> {
        if critical {
            self.critical.push(id);
        }
        match id {
            oid::BASIC_CONSTRAINTS => self.status = Some(parse_ca_status(value)?),
            oid::KEY_USAGE => self.usage = parse_key_usage(value)?,
            oid::EXT_KEY_USAGE => self.eku = parse_extended_key_usages(value)?,
            oid::NAME_CONSTRAINTS => self.names = Some(parse_name_constraints(value)?),
            oid::CERTIFICATE_POLICIES => {
                self.policies.oids = parse_certificate_policies(value, critical)?;
            }
            oid::POLICY_MAPPINGS => self.policies.mappings = parse_policy_mappings(value)?,
            oid::POLICY_CONSTRAINTS => {
                (self.policies.limits.explicit, self.policies.limits.mapping) =
                    parse_policy_constraints(value)?;
            }
            oid::INHIBIT_ANY_POLICY => {
                self.policies.limits.any = Some(parse_inhibit_any_policy(value)?);
            }
            oid::SUBJECT_ALT_NAME => self.san.decode(value, critical)?,
            // Only a DER NULL exempts a responder from CRL checks.
            oid::ID_PKIX_OCSP_NOCHECK => self.ocsp_nocheck = value == [5, 0],
            _ => {}
        }
        Ok(())
    }
}

impl Certificate {
    #[cfg(test)]
    pub(crate) fn sans(&self) -> Result<SubjectAltNames<'_>, Error> {
        let mut san = SubjectAltNames::default();
        self.walk_extensions(|id, critical, value| {
            if id == oid::SUBJECT_ALT_NAME {
                san.decode(value, critical)?;
            }
            Ok(())
        })?;
        Ok(san)
    }

    pub(crate) fn decode_checked(der: &[u8]) -> Result<ParsedCert<'_>, Error> {
        let fields = Self::decode_fields(der)?;
        let key = fields.subject_key()?;
        Ok(ParsedCert { key, fields })
    }

    /// Everything but the subject's key, which can fail for other reasons.
    pub(crate) fn decode_fields(der: &[u8]) -> Result<CertFields<'_>, Error> {
        let mut contents = Contents::default();
        let (frame, signature) = Frame::read(der, |id, critical, value| {
            contents.extension(id, critical, value)
        })?;
        let unstated = if frame.version < 3 {
            CaStatus::LegacyUnstated
        } else {
            CaStatus::EndEntity
        };
        let status = contents.status.unwrap_or(unstated);
        if frame.subject == EMPTY_NAME {
            check_empty_subject(status, contents.usage)?;
        }
        let algorithm = SignatureAlgorithmIdentifier::from_der(frame.sig_algid)?;
        Ok(CertFields {
            der,
            tbs: frame.tbs,
            algorithm,
            signature,
            serial: frame.serial,
            self_issued: frame.subject == frame.issuer,
            issuer: frame.issuer,
            validity: frame.validity,
            subject: frame.subject,
            common_name: frame.common_name,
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
        })
    }
}
